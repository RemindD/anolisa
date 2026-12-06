// SPDX-License-Identifier: Apache-2.0
#define CGROUP_ID_LEN 64
#define MAX_POD_CHILDREN 64

struct owner {
    char pod[64];
    char container[CGROUP_ID_LEN + 2];
};

enum snapshot_state { SNAPSHOT_UNOBSERVED, SNAPSHOT_COMPLETE, SNAPSHOT_TRUNCATED, SNAPSHOT_INCOMPLETE };
struct observation {
    char target[CGROUP_ID_LEN + 1];
    unsigned int state;
    unsigned long long id;
};
