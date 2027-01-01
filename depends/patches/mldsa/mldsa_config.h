// Copyright (c) 2026 The Dash Core developers
// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef FIRO_MLDSA_CONFIG_H
#define FIRO_MLDSA_CONFIG_H

/* Replaces the default configuration of mldsa. Whatever is not set here is off: the
 * library uses its portable C backend and its own SHA-3.
 *
 * MLD_CONFIG_NO_RANDOMIZED_API leaves out the functions that draw randomness themselves, so
 * the library needs no random number generator: the caller passes the 32 bytes that a
 * signature takes. MLD_CONFIG_INTERNAL_API_QUALIFIER makes every symbol but the API local to
 * the one compilation unit. */
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX firo_mldsa65
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#endif // FIRO_MLDSA_CONFIG_H
