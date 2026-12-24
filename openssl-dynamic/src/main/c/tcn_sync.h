/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
#ifndef TCN_SYNC_H
#define TCN_SYNC_H

/*
 * Minimal portable threading primitives: a read-write lock, a mutex and 32-bit atomic counters.
 *
 * - POSIX: pthreads + the GCC / Clang __atomic builtins (GCC >= 4.7, any Clang).
 * - Windows: SRWLOCK / CRITICAL_SECTION + Interlocked* (Vista or later).
 *
 * <stdatomic.h> is deliberately not used as MSVC only supports it behind /experimental:c11atomics.
 *
 * All *_init(...) macros evaluate to 0 on success and a non-zero error code otherwise.
 */

#include <stdint.h>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

typedef SRWLOCK tcn_rwlock_t;
#define tcn_rwlock_init(l)      (InitializeSRWLock(l), 0)
#define tcn_rwlock_destroy(l)   ((void)(l)) /* SRWLOCKs do not need to be destroyed */
#define tcn_rwlock_rdlock(l)    AcquireSRWLockShared(l)
#define tcn_rwlock_rdunlock(l)  ReleaseSRWLockShared(l)
#define tcn_rwlock_wrlock(l)    AcquireSRWLockExclusive(l)
#define tcn_rwlock_wrunlock(l)  ReleaseSRWLockExclusive(l)

typedef CRITICAL_SECTION tcn_mutex_t;
#define tcn_mutex_init(m)       (InitializeCriticalSection(m), 0)
#define tcn_mutex_destroy(m)    DeleteCriticalSection(m)
#define tcn_mutex_lock(m)       EnterCriticalSection(m)
#define tcn_mutex_unlock(m)     LeaveCriticalSection(m)

typedef volatile LONG tcn_atomic_uint32_t;
#define tcn_atomic_inc32(p)     ((void) InterlockedIncrement(p))
#define tcn_atomic_dec32(p)     ((uint32_t) InterlockedDecrement(p)) /* returns the new value */
#define tcn_atomic_read32(p)    ((uint32_t) InterlockedCompareExchange((p), 0, 0))

#else

#include <pthread.h>

typedef pthread_rwlock_t tcn_rwlock_t;
#define tcn_rwlock_init(l)      pthread_rwlock_init((l), NULL)
#define tcn_rwlock_destroy(l)   ((void) pthread_rwlock_destroy(l))
#define tcn_rwlock_rdlock(l)    ((void) pthread_rwlock_rdlock(l))
#define tcn_rwlock_rdunlock(l)  ((void) pthread_rwlock_unlock(l))
#define tcn_rwlock_wrlock(l)    ((void) pthread_rwlock_wrlock(l))
#define tcn_rwlock_wrunlock(l)  ((void) pthread_rwlock_unlock(l))

typedef pthread_mutex_t tcn_mutex_t;
#define tcn_mutex_init(m)       pthread_mutex_init((m), NULL)
#define tcn_mutex_destroy(m)    ((void) pthread_mutex_destroy(m))
#define tcn_mutex_lock(m)       ((void) pthread_mutex_lock(m))
#define tcn_mutex_unlock(m)     ((void) pthread_mutex_unlock(m))

/*
 * Relaxed ordering is enough for statistics counters and for taking a reference. Dropping a reference
 * needs acquire-release ordering so that all writes are visible to whoever frees the object.
 */
typedef uint32_t tcn_atomic_uint32_t;
#define tcn_atomic_inc32(p)     ((void) __atomic_fetch_add((p), 1, __ATOMIC_RELAXED))
#define tcn_atomic_dec32(p)     ((uint32_t) __atomic_sub_fetch((p), 1, __ATOMIC_ACQ_REL)) /* returns the new value */
#define tcn_atomic_read32(p)    ((uint32_t) __atomic_load_n((p), __ATOMIC_RELAXED))

#endif /* _WIN32 */

#endif /* TCN_SYNC_H */
