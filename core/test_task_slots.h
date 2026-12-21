/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* White-box fixtures that seed an arbitrary scheduler slot. Include after sched.c. */
#include <assert.h>

static inline task *test_task_at(d2k_sched *s, size_t index) {
    assert(index < SCHED_MAX_TASKS);
    while (s->task_count <= index) {
        task *slot = task_append_slot(s);
        assert(slot);
    }
    return s->tasks[index];
}
