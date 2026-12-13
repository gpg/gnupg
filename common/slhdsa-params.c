/* slhdsa-params.c - SLH-DSA parameters and keygrips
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

#include <config.h>

#include "util.h"
#include "slhdsa.h"

/* Lengths and algorithm names from RFC 9980 section 6.1.  */
static const struct
{
  pubkey_algo_t algo;
  const char *name;
  size_t pklen;
  size_t siglen;
} algorithms[] = {
  { PUBKEY_ALGO_SLH_DSA_128S, "SLH-DSA-SHAKE-128s", 32, 7856 },
  { PUBKEY_ALGO_SLH_DSA_128F, "SLH-DSA-SHAKE-128f", 32, 17088 },
  { PUBKEY_ALGO_SLH_DSA_256S, "SLH-DSA-SHAKE-256s", 64, 29792 }
};


const char *
gnupg_slhdsa_algo_name (pubkey_algo_t algo)
{
  size_t i;

  for (i = 0; i < DIM (algorithms); i++)
    if (algorithms[i].algo == algo)
      return algorithms[i].name;
  return NULL;
}


size_t
gnupg_slhdsa_pubkey_len (pubkey_algo_t algo)
{
  size_t i;

  for (i = 0; i < DIM (algorithms); i++)
    if (algorithms[i].algo == algo)
      return algorithms[i].pklen;
  return 0;
}


size_t
gnupg_slhdsa_seckey_len (pubkey_algo_t algo)
{
  return 2 * gnupg_slhdsa_pubkey_len (algo);
}


size_t
gnupg_slhdsa_sig_len (pubkey_algo_t algo)
{
  size_t i;

  for (i = 0; i < DIM (algorithms); i++)
    if (algorithms[i].algo == algo)
      return algorithms[i].siglen;
  return 0;
}


gpg_error_t
gnupg_slhdsa_keygrip (pubkey_algo_t algo, const unsigned char *pk,
                      size_t pklen, unsigned char *grip)
{
  unsigned char *canonical;
  size_t canonical_len;
  gcry_sexp_t public_key = NULL;
  const char *name = gnupg_slhdsa_algo_name (algo);
  gpg_error_t err;

  if (!name || !pk || pklen != gnupg_slhdsa_pubkey_len (algo))
    return gpg_error (GPG_ERR_BAD_PUBKEY);
  err = gcry_sexp_build (&public_key, NULL, "(slh-dsa(algorithm %s)(p %b))",
                        name, (int)pklen, pk);
  if (!err)
    err = make_canon_sexp (public_key, &canonical, &canonical_len);
  gcry_sexp_release (public_key);
  if (err)
    return err;

  gcry_md_hash_buffer (GCRY_MD_SHA1, grip, canonical, canonical_len);
  xfree (canonical);
  return 0;
}


pubkey_algo_t
gnupg_slhdsa_algo_from_name (const char *name)
{
  size_t i;

  for (i = 0; name && i < DIM (algorithms); i++)
    if (!ascii_strcasecmp (algorithms[i].name, name))
      return algorithms[i].algo;
  return 0;
}
