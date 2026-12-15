/*
 * biscuits.h -- Biscuit authorization tokens in a single C99 header.
 *
 * Copyright 2026 davlgd
 * Licensed under the Apache License, Version 2.0. See LICENSE.
 * Includes public domain TweetNaCl code and optional ISC-licensed
 * ref10 routines from libsodium. See the notice in 45_ref10.inc.
 *
 * GENERATED FILE -- do not edit. Sources live in src/, assembled by
 * tools/amalgamate.py. Run `make amalgamate` after editing a fragment.
 *
 * ---------------------------------------------------------------------------
 * Usage
 * ---------------------------------------------------------------------------
 * Drop this file in your project. In exactly one translation unit:
 *
 *     #define BISCUITS_IMPLEMENTATION
 *     #include "biscuits.h"
 *
 * Everywhere else, include it plain.
 *
 * ---------------------------------------------------------------------------
 * Design invariants
 * ---------------------------------------------------------------------------
 * The host supplies storage and owns the lifetime of borrowed input.
 * A reset invalidates all arena views. Check return values before reading
 * results. Require BS_OK with BS_DECISION_ALLOW for bs_verify_and_authorize
 * or BS_VERDICT_ALLOW for the lower-level bs_authorize.
 *
 * The library uses explicit stacks, bounded pools, checked byte accessors
 * and a limited C runtime. Review work limits and aliasing separately.
 * Host callbacks and cryptographic providers have their own resource costs.
 * See docs/SAFETY.md for the checks and their limits.
 *
 * Experimental. Read SECURITY.md before integrating this header.
 */

#ifndef BISCUITS_H_INCLUDED
#define BISCUITS_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
