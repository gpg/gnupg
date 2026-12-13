/* slhdsa.h - SLH-DSA operations for OpenPGP
 *
 * This file is part of GnuPG.
 *
 * GnuPG is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * GnuPG is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#ifndef GNUPG_COMMON_SLHDSA_H
#define GNUPG_COMMON_SLHDSA_H

#include <gcrypt.h>
#include "openpgpdefs.h"

const char *gnupg_slhdsa_algo_name (pubkey_algo_t algo);
pubkey_algo_t gnupg_slhdsa_algo_from_name (const char *name);
pubkey_algo_t gnupg_slhdsa_key_algo (gcry_sexp_t key);
gpg_error_t gnupg_slhdsa_generate (pubkey_algo_t algo, gcry_sexp_t *r_key);
gpg_error_t gnupg_slhdsa_public_key (gcry_sexp_t key, gcry_sexp_t *r_key);
size_t gnupg_slhdsa_pubkey_len (pubkey_algo_t algo);
size_t gnupg_slhdsa_seckey_len (pubkey_algo_t algo);
size_t gnupg_slhdsa_sig_len (pubkey_algo_t algo);
gpg_error_t gnupg_slhdsa_test_algo (pubkey_algo_t algo);
gpg_error_t gnupg_slhdsa_keygrip (pubkey_algo_t algo,
                                const unsigned char *pk, size_t pklen,
                                unsigned char *grip);
gpg_error_t gnupg_slhdsa_verify (pubkey_algo_t algo, gcry_mpi_t pk,
                              gcry_mpi_t sig, gcry_mpi_t digest);
gpg_error_t gnupg_slhdsa_sign (gcry_sexp_t skey,
                            const unsigned char *digest, size_t digestlen,
                            gcry_sexp_t *r_sig);
gpg_error_t gnupg_slhdsa_private_keygrip (gcry_sexp_t key, unsigned char *grip);

#endif /* GNUPG_COMMON_SLHDSA_H */
