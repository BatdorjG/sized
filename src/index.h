#ifndef SIZED_INDEX_H
#define SIZED_INDEX_H

#include <stdint.h>
#include <stddef.h>

struct index_state;

struct index_state *index_open(const char *file, const char *root, const char *state);
void index_close(struct index_state *index);
int index_fd(struct index_state *index);
int index_sync(struct index_state *index);
int index_update(struct index_state *index);
int index_size(struct index_state *index, uint64_t dev, uint64_t ino, uint64_t *bytes);

#endif
