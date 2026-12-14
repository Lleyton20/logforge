#include "logforge.h"

#include <stdlib.h>
#include <string.h>

/* Open-addressing hash table with linear probing.
 *
 * Why open addressing here: keys are short strings (IPs, usernames),
 * entries are never deleted, and the workload is insert-or-increment.
 * A flat array of entries keeps everything cache-friendly, needs no
 * per-node allocation, and resize is a simple rehash of the array.
 * The cost is clustering under high load, which we avoid by growing
 * at 70% load factor. No tombstones are needed because there is no
 * delete operation; empty slots terminate probe chains.
 */

#define LF_HT_MIN_CAP 8
#define LF_HT_LOAD_NUM 7 /* grow when (len + 1) / cap >= 7/10 */
#define LF_HT_LOAD_DEN 10

uint64_t lf_hash_str(const char *s)
{
    /* FNV-1a 64-bit: cheap, good avalanche for short keys. */
    uint64_t h = UINT64_C(14695981039346656037);
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        h ^= (uint64_t)*p++;
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static size_t round_up_pow2(size_t n)
{
    size_t cap = LF_HT_MIN_CAP;
    while (cap < n) {
        if (cap > SIZE_MAX / 2)
            return 0;
        cap *= 2;
    }
    return cap;
}

bool lf_ht_init(lf_ht *ht, size_t initial_cap)
{
    size_t cap = round_up_pow2(initial_cap);
    if (cap == 0)
        return false;
    ht->slots = calloc(cap, sizeof *ht->slots);
    if (!ht->slots)
        return false;
    ht->cap = cap;
    ht->len = 0;
    return true;
}

void lf_ht_free(lf_ht *ht)
{
    if (!ht->slots)
        return;
    for (size_t i = 0; i < ht->cap; i++) {
        free(ht->slots[i].key);
        free(ht->slots[i].fail_times);
    }
    free(ht->slots);
    ht->slots = NULL;
    ht->cap = 0;
    ht->len = 0;
}

/* Move every occupied entry into a fresh table of new_cap slots.
 * Entry structs are copied wholesale, so ownership of key/fail_times
 * transfers to the new array; the old array shell is freed. */
static bool lf_ht_resize(lf_ht *ht, size_t new_cap)
{
    lf_entry *fresh = calloc(new_cap, sizeof *fresh);
    if (!fresh)
        return false;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < ht->cap; i++) {
        if (!ht->slots[i].occupied)
            continue;
        size_t idx = (size_t)ht->slots[i].hash & mask;
        while (fresh[idx].occupied)
            idx = (idx + 1) & mask;
        fresh[idx] = ht->slots[i];
    }
    free(ht->slots);
    ht->slots = fresh;
    ht->cap = new_cap;
    return true;
}

lf_entry *lf_ht_lookup(lf_ht *ht, const char *key)
{
    if (!ht->slots || ht->cap == 0)
        return NULL;
    uint64_t hash = lf_hash_str(key);
    size_t mask = ht->cap - 1;
    size_t idx = (size_t)hash & mask;
    while (ht->slots[idx].occupied) {
        if (ht->slots[idx].hash == hash &&
            strcmp(ht->slots[idx].key, key) == 0)
            return &ht->slots[idx];
        idx = (idx + 1) & mask;
    }
    return NULL;
}

lf_entry *lf_ht_get_or_insert(lf_ht *ht, const char *key)
{
    if (!ht->slots || ht->cap == 0)
        return NULL;

    /* Grow before inserting so probe chains stay short. */
    if ((ht->len + 1) * LF_HT_LOAD_DEN >= ht->cap * LF_HT_LOAD_NUM) {
        if (ht->cap > SIZE_MAX / 2)
            return NULL;
        if (!lf_ht_resize(ht, ht->cap * 2))
            return NULL;
    }

    uint64_t hash = lf_hash_str(key);
    size_t mask = ht->cap - 1;
    size_t idx = (size_t)hash & mask;
    while (ht->slots[idx].occupied) {
        if (ht->slots[idx].hash == hash &&
            strcmp(ht->slots[idx].key, key) == 0)
            return &ht->slots[idx];
        idx = (idx + 1) & mask;
    }

    char *copy = strdup(key);
    if (!copy)
        return NULL;
    lf_entry *e = &ht->slots[idx];
    memset(e, 0, sizeof *e);
    e->key = copy;
    e->hash = hash;
    e->occupied = true;
    ht->len++;
    return e;
}
