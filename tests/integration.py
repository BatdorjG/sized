"""Exercise inotify, the SQLite index and the client protocol on a disposable tree."""
from pathlib import Path
import os
import select
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess as sp
import tempfile
import time

project = Path(__file__).resolve().parents[1]
magic = b"SIZED001"
cc = shlex.split(os.getenv("CC", "cc"))


def build_tests(tmp):
    server = project / "sized"
    sources = [project.parent / "src/main.c", project.parent / "ls/src/main.c"]
    source = next((f for f in sources if f.exists()), None)
    client = None
    # Use production sockets whenever this machine permits binding one.
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as probe:
        try:
            probe.bind(str(tmp / "probe"))
            pipes = False
        except PermissionError:
            pipes = True
    extra = shlex.split(os.environ.get("TEST_CFLAGS", ""))
    if pipes:
        print("AF_UNIX bind unavailable, using test pipes for transport", flush=True)
        extra += [project / "tests/transport.c",
                  "-Wl,--wrap=bind,--wrap=listen,--wrap=accept4,--wrap=connect,"
                  "--wrap=getsockopt,--wrap=send,--wrap=recv"]
    if extra:
        server = tmp / "test-server"
        sp.run([*cc, "-g", *sorted((project / "src").glob("*.c")),
                *extra, "-lsqlite3", "-o", server], check=True)
    if source:
        client = tmp / "test-client"
        sp.run([*cc, "-g", "-fopenmp", source, *extra, "-o", client], check=True)
    return server, client, pipes


def expected(directory):
    seen = set()
    def visit(d):
        size = 0
        for f in d.iterdir():
            st = f.lstat()
            if stat.S_ISDIR(st.st_mode):
                size += visit(f)
            elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                key = (st.st_dev, st.st_ino)
                if key not in seen:
                    size += st.st_size
                    seen.add(key)
        return size
    return visit(directory)


class Service:
    def __init__(self, tmp, server, pipes):
        self.runtime = tmp / "run"
        self.runtime.mkdir(mode=0o700)
        self.env = dict(os.environ, HOME=str(tmp / "home"), XDG_STATE_HOME=str(tmp / "state"),
                        XDG_RUNTIME_DIR=str(self.runtime), OMP_NUM_THREADS="2")
        self.database = tmp / "state/sized/sizes.db"
        self.server = server
        self.pipes = pipes
        self.fds = ()
        self.client_fds = ()
        self.process = None

    def start(self, during_scan=None):
        env = self.env.copy()
        if self.pipes:
            rd, wr = os.pipe()
            rx, tx = os.pipe()
            self.fds = rd, tx
            self.client_fds = rx, wr
            env.update(TEST_READ_FD=str(rd), TEST_WRITE_FD=str(tx))
            self.env.update(TEST_READ_FD=str(rx), TEST_WRITE_FD=str(wr))
        self.process = sp.Popen([self.server], env=env, pass_fds=self.fds, stderr=sp.PIPE,
                                bufsize=0)
        if during_scan:
            during_scan(self.process.pid)
        self.wait_ready()

    def wait_ready(self):
        while select.select([self.process.stderr], [], [], 20)[0]:
            line = self.process.stderr.readline()
            if line.startswith(b"Ready on "):
                return
            if not line:
                raise AssertionError(f"server exited: {self.process.wait()}")
            print(line.decode(errors="replace").strip())
        raise AssertionError("server did not become ready")

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=10)
            for fd in self.fds + self.client_fds:
                os.close(fd)
            msg = self.process.stderr.read()
            rc = self.process.returncode
            self.process = None
            assert rc == 0, (rc, msg)

    def request(self, data):
        if self.pipes:
            rx, wr = self.client_fds
            os.write(wr, data)
            return os.read(rx, 4096) if select.select([rx], [], [], .2)[0] else b""
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
            sock.settimeout(2)
            sock.connect(str(self.runtime / "sized.sock"))
            sock.sendall(data)
            return sock.recv(4096)

    def verify(self, *dirs):
        body = magic
        for d in dirs:
            st = d.stat()
            body += struct.pack("=QQ", st.st_dev, st.st_ino)
        wanted = [expected(d) for d in dirs]
        result = self.request(body)
        assert result[:8] == magic, (dirs, result, self.process.poll())
        actual = list(struct.unpack("=" + "Q"*len(dirs), result[8:]))
        assert actual == wanted, (dirs, actual, wanted)

    def check_client(self, client, root):
        if client:
            for flags in [[], ["-a"]]:
                def run(extra):
                    return sp.check_output([client, *extra, *flags, root],
                                           env=self.env, pass_fds=self.client_fds)
                assert run([]) == run(["--live"])

    def overflow(self, target):
        limit = int(Path("/proc/sys/fs/inotify/max_queued_events").read_text())
        if limit > 100_000:
            print("SKIP overflow on host with unusually large event queue")
            return
        pid = self.process.pid
        os.kill(pid, signal.SIGSTOP)
        try:
            os.waitpid(pid, os.WUNTRACED)
            for _ in range(limit // 2 + 32):
                with target.open("ab") as f:
                    f.write(b"x")
        finally:
            os.kill(pid, signal.SIGCONT)
        self.wait_ready()
        print("PASS kernel event queue overflow and recovery")


def test(tmp):
    server, client, pipes = build_tests(tmp)
    svc = Service(tmp, server, pipes)
    home = tmp / "home"
    a, b = home / "a", home / "b"
    a.mkdir(parents=True)
    b.mkdir()
    f = a / "file name"
    f.write_bytes(b"hello")
    try:
        svc.start()
        svc.verify(home, a, b)
        svc.check_client(client, home)
        assert not svc.request(b"unsupported")
        assert not svc.request(magic + struct.pack("=QQ", 0, 0))
        os.link(f, b / "shared")
        os.link(f, a / "duplicate")
        svc.verify(home, a, b)
        f.write_bytes(b"larger than before")
        svc.verify(home, a, b)
        f.unlink()
        svc.verify(home, a, b)
        shutil.copy(b / "shared", a / ".hidden")
        os.symlink("..", a / "loop")
        os.symlink("missing", a / "broken")
        os.mkfifo(a / "fifo")
        svc.verify(home, a, b)
        svc.check_client(client, home)
        (a / ".hidden").replace(b / "shared")
        svc.verify(home, a, b)
        folder = tmp / "external"
        (folder / "sub").mkdir(parents=True)
        (folder / "sub/test").write_bytes(b"moved in")
        folder.rename(a / "in")
        svc.verify(home, a, b, a / "in/sub")
        (a / "in").rename(b / "out")
        svc.verify(home, a, b, b / "out")
        (b / "out/sub/test").write_bytes(b"x")
        svc.verify(home, a, b)
        (b / "out").rename(tmp / "external")
        svc.verify(home, a, b)
        (tmp / "external/sub/test").write_bytes(b"outside the index")
        svc.verify(home, a, b)
        os.truncate(b / "shared", 5_000_000_000)
        svc.verify(home, a, b)
        for i in range(200):
            d = a / f"data{i}"
            d.mkdir()
            (d / "new").write_bytes(b"data" * i)
        svc.verify(home, a, b)
        shutil.rmtree(a)
        svc.verify(home, b)
        svc.check_client(client, home)
        svc.stop()
        assert svc.database.stat().st_mode & 0o077 == 0
        (b / "shared").unlink()
        a.mkdir()
        (a / "offline").write_text("changed during downtime")
        svc.start()
        svc.verify(home, a, b)
        with sqlite3.connect(svc.database) as db:
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert not list(db.execute("PRAGMA foreign_key_check"))
            assert db.execute("select count(*) from entries").fetchone() == (3,)
        svc.overflow(a / "offline")
        svc.verify(home, a, b)
        svc.stop()
        bulk = b / "bulk"
        bulk.mkdir()
        for i in range(5000):
            (bulk / str(i)).touch()

        def modify_during_scan(pid):
            # Wait for the first real watch before changing the root.
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                try:
                    if any("inotify wd:" in f.read_text()
                           for f in Path(f"/proc/{pid}/fdinfo").iterdir()):
                        break
                except FileNotFoundError:
                    pass
            else:
                raise AssertionError("did not observe a watch")
            for i in range(50):
                (home / "in progress").write_bytes(b"x" * i)
            (home / "in progress").rename(a / "arrived")

        svc.start(modify_during_scan)
        svc.verify(home, a, b)
        print("PASS changes during startup")
        print("PASS startup, query, edits, hard links, moves, deletion, sparse files and restart")
        if client:
            print("PASS ls client matches --live")
        svc.stop()

        # A deliberately observable cache hit. A live walk would include the
        # database itself, while the monitored tree excludes its state folder.
        svc.env["XDG_STATE_HOME"] = str(home / "state")
        svc.start()
        state = home / "state"
        db = state / "sized/sizes.db"
        assert db.stat().st_size > 0
        if client:
            def state_size(*flags):
                output = sp.check_output([client, *flags, home], env=svc.env,
                                         pass_fds=svc.client_fds)
                return next(int(r.split()[4]) for r in output.splitlines()
                            if r.endswith(b"  state"))
            assert state_size("--live") > 0
            assert state_size() == 0
        svc.verify(a, b)
        print("PASS database exclusion and cache lookup")
    finally:
        svc.stop()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sized-test-") as folder:
        test(Path(folder))
