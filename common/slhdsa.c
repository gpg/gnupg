/* slhdsa.c - SLH-DSA operations for OpenPGP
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
#include <string.h>

#ifdef ENABLE_SLH_DSA
# include <openssl/core_names.h>
# include <openssl/evp.h>
# include <openssl/params.h>
#endif

#include "util.h"
#include "slhdsa.h"


gpg_error_t
gnupg_slhdsa_test_algo (pubkey_algo_t algo)
{
#ifdef ENABLE_SLH_DSA
  const char *name = gnupg_slhdsa_algo_name (algo);
  EVP_SIGNATURE *implementation = name ? EVP_SIGNATURE_fetch (NULL, name, NULL)
                                       : NULL;

  if (implementation)
    {
      EVP_SIGNATURE_free (implementation);
      return 0;
    }
#else
  (void)algo;
#endif
  return gpg_error (GPG_ERR_PUBKEY_ALGO);
}


#ifdef ENABLE_SLH_DSA
static const unsigned char *
opaque_bytes (gcry_mpi_t mpi, size_t *length)
{
  unsigned int bits;
  const unsigned char *data;

  if (!mpi || !gcry_mpi_get_flag (mpi, GCRYMPI_FLAG_OPAQUE))
    return NULL;
  data = gcry_mpi_get_opaque (mpi, &bits);
  if (bits % 8)
    return NULL;
  *length = bits / 8;
  return data;
}
#endif


pubkey_algo_t
gnupg_slhdsa_key_algo (gcry_sexp_t key)
{
  gcry_sexp_t params;
  const char *name;
  char buf[sizeof "SLH-DSA-SHAKE-128s"];
  size_t namelen;
  pubkey_algo_t algo = 0;

  params = gcry_sexp_nth (key, 1);
  if (params)
    {
      name = gcry_sexp_nth_data (params, 0, &namelen);
      if (name && namelen == sizeof buf - 1 && !memchr (name, 0, namelen))
        {
          memcpy (buf, name, namelen);
          buf[namelen] = 0;
          algo = gnupg_slhdsa_algo_from_name (buf);
          if (algo && strcmp (buf, gnupg_slhdsa_algo_name (algo)))
            algo = 0;
        }
      gcry_sexp_release (params);
    }
  return algo;
}


gpg_error_t
gnupg_slhdsa_public_key (gcry_sexp_t key, gcry_sexp_t *r_key)
{
  pubkey_algo_t algo = gnupg_slhdsa_key_algo (key);
  gcry_sexp_t pub;
  const void *pk;
  size_t pklen;
  gpg_error_t err;

  *r_key = NULL;
  pub = gcry_sexp_find_token (key, "p", 0);
  pk = pub ? gcry_sexp_nth_data (pub, 1, &pklen) : NULL;
  if (!algo || !pk || pklen != gnupg_slhdsa_pubkey_len (algo))
    err = gpg_error (GPG_ERR_BAD_PUBKEY);
  else
    err = gcry_sexp_build (r_key, NULL, "(public-key(%s(p %b)))",
                           gnupg_slhdsa_algo_name (algo), (int)pklen, pk);
  gcry_sexp_release (pub);
  return err;
}


static gpg_error_t
read_private_key (gcry_sexp_t key, pubkey_algo_t *r_algo,
                  gcry_sexp_t *r_pub, gcry_sexp_t *r_sec)
{
  const void *tag, *pk, *sk;
  size_t taglen, pklen, sklen;
  pubkey_algo_t algo = gnupg_slhdsa_key_algo (key);

  *r_pub = NULL;
  *r_sec = NULL;
  tag = gcry_sexp_nth_data (key, 0, &taglen);
  if (!algo || !tag || taglen != 11 || memcmp (tag, "private-key", 11))
    return gpg_error (GPG_ERR_BAD_SECKEY);

  *r_pub = gcry_sexp_find_token (key, "p", 0);
  *r_sec = gcry_sexp_find_token (key, "s", 0);
  if (!*r_pub || !*r_sec)
    return gpg_error (GPG_ERR_BAD_SECKEY);
  pk = gcry_sexp_nth_data (*r_pub, 1, &pklen);
  sk = gcry_sexp_nth_data (*r_sec, 1, &sklen);
  /* FIPS 205 encodes the public key as the last half of the secret key.  */
  if (!pk || !sk || pklen != gnupg_slhdsa_pubkey_len (algo)
      || sklen != gnupg_slhdsa_seckey_len (algo)
      || memcmp (pk, (const unsigned char *)sk + pklen, pklen))
    return gpg_error (GPG_ERR_BAD_SECKEY);
  *r_algo = algo;
  return 0;
}


gpg_error_t
gnupg_slhdsa_private_keygrip (gcry_sexp_t key, unsigned char *grip)
{
  gcry_sexp_t pub, sec;
  pubkey_algo_t algo;
  const void *pk;
  size_t pklen;
  gpg_error_t err;

  err = read_private_key (key, &algo, &pub, &sec);
  if (!err)
    {
      pk = gcry_sexp_nth_data (pub, 1, &pklen);
      err = gnupg_slhdsa_keygrip (algo, pk, pklen, grip);
    }
  gcry_sexp_release (pub);
  gcry_sexp_release (sec);
  return err;
}


#ifdef ENABLE_SLH_DSA
static EVP_PKEY *
make_pkey (pubkey_algo_t algo, const void *pk, size_t pklen,
           const void *sk, size_t sklen)
{
  EVP_PKEY_CTX *ctx;
  EVP_PKEY *key = NULL;
  OSSL_PARAM params[3];

  ctx = EVP_PKEY_CTX_new_from_name (NULL, gnupg_slhdsa_algo_name (algo), NULL);
  if (!ctx)
    return NULL;
  params[0] = OSSL_PARAM_construct_octet_string (OSSL_PKEY_PARAM_PUB_KEY,
                                                (void *)pk, pklen);
  params[1] = sk ? OSSL_PARAM_construct_octet_string (OSSL_PKEY_PARAM_PRIV_KEY,
                                                      (void *)sk, sklen)
                 : OSSL_PARAM_construct_end ();
  params[2] = OSSL_PARAM_construct_end ();
  if (EVP_PKEY_fromdata_init (ctx) <= 0
      || EVP_PKEY_fromdata (ctx, &key, sk ? EVP_PKEY_KEYPAIR
                                        : EVP_PKEY_PUBLIC_KEY, params) <= 0)
    {
      EVP_PKEY_free (key);
      key = NULL;
    }
  EVP_PKEY_CTX_free (ctx);
  return key;
}
#endif


gpg_error_t
gnupg_slhdsa_verify (pubkey_algo_t algo, gcry_mpi_t pk, gcry_mpi_t sig,
                    gcry_mpi_t digest)
{
#ifdef ENABLE_SLH_DSA
  EVP_PKEY *key;
  EVP_MD_CTX *ctx;
  size_t pklen, siglen, digestlen;
  const unsigned char *pkbytes, *sigbytes, *digestbytes;
  gpg_error_t err;

  pkbytes = opaque_bytes (pk, &pklen);
  sigbytes = opaque_bytes (sig, &siglen);
  digestbytes = opaque_bytes (digest, &digestlen);
  if (!pkbytes || pklen != gnupg_slhdsa_pubkey_len (algo))
    return gpg_error (GPG_ERR_BAD_PUBKEY);
  if (!sigbytes || siglen != gnupg_slhdsa_sig_len (algo))
    return gpg_error (GPG_ERR_BAD_SIGNATURE);
  if (!digestbytes || digestlen < 32)
    return gpg_error (GPG_ERR_DIGEST_ALGO);

  key = make_pkey (algo, pkbytes, pklen, NULL, 0);
  ctx = EVP_MD_CTX_new ();
  if (!key || !ctx || EVP_DigestVerifyInit (ctx, NULL, NULL, NULL, key) != 1)
    err = gpg_error (GPG_ERR_GENERAL);
  else if (EVP_DigestVerify (ctx, sigbytes, siglen, digestbytes, digestlen) != 1)
    err = gpg_error (GPG_ERR_BAD_SIGNATURE);
  else
    err = 0;
  EVP_MD_CTX_free (ctx);
  EVP_PKEY_free (key);
  return err;
#else
  (void)algo;
  (void)pk;
  (void)sig;
  (void)digest;
  return gpg_error (GPG_ERR_PUBKEY_ALGO);
#endif
}


gpg_error_t
gnupg_slhdsa_generate (pubkey_algo_t algo, gcry_sexp_t *r_key)
{
  *r_key = NULL;
#ifdef ENABLE_SLH_DSA
  {
    const char *name = gnupg_slhdsa_algo_name (algo);
    const size_t pklen = gnupg_slhdsa_pubkey_len (algo);
    const size_t sklen = gnupg_slhdsa_seckey_len (algo);
    unsigned char pk[64], *sk;
    size_t n;
    EVP_PKEY *key;
    gpg_error_t err;

    if (!name)
      return gpg_error (GPG_ERR_PUBKEY_ALGO);
    sk = xtrymalloc_secure (sklen);
    if (!sk)
      return gpg_error_from_syserror ();
    key = EVP_PKEY_Q_keygen (NULL, NULL, name);
    if (!key
        || !EVP_PKEY_get_octet_string_param (key, OSSL_PKEY_PARAM_PUB_KEY,
                                             pk, sizeof pk, &n)
        || n != pklen
        || !EVP_PKEY_get_octet_string_param (key, OSSL_PKEY_PARAM_PRIV_KEY,
                                             sk, sklen, &n)
        || n != sklen)
      err = gpg_error (GPG_ERR_GENERAL);
    else
      err = gcry_sexp_build (r_key, NULL,
                             "(key-data(public-key(%s(p %b)))"
                             "(private-key(%s(p %b)(s %b))))",
                             name, (int)pklen, pk, name, (int)pklen, pk,
                             (int)sklen, sk);
    EVP_PKEY_free (key);
    xfree (sk);
    return err;
  }
#else
  (void)algo;
  return gpg_error (GPG_ERR_PUBKEY_ALGO);
#endif
}


gpg_error_t
gnupg_slhdsa_sign (gcry_sexp_t skey, const unsigned char *digest,
                  size_t digestlen, gcry_sexp_t *r_sig)
{
  *r_sig = NULL;
#ifdef ENABLE_SLH_DSA
  {
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    gcry_sexp_t pub = NULL, sec = NULL;
    pubkey_algo_t algo;
    const unsigned char *pk, *sk;
    unsigned char *sig = NULL;
    size_t pklen, sklen, siglen;
    gpg_error_t err;

    if (digestlen < 32)
      return gpg_error (GPG_ERR_DIGEST_ALGO);
    err = read_private_key (skey, &algo, &pub, &sec);
    if (err)
      goto leave;
    pk = gcry_sexp_nth_data (pub, 1, &pklen);
    sk = gcry_sexp_nth_data (sec, 1, &sklen);
    key = make_pkey (algo, pk, pklen, sk, sklen);
    ctx = EVP_MD_CTX_new ();
    siglen = gnupg_slhdsa_sig_len (algo);
    sig = xtrymalloc (siglen);
    if (!sig)
      err = gpg_error_from_syserror ();
    else if (!key || !ctx
             || EVP_DigestSignInit (ctx, NULL, NULL, NULL, key) != 1
             || EVP_DigestSign (ctx, sig, &siglen, digest, digestlen) != 1
             || siglen != gnupg_slhdsa_sig_len (algo))
      err = gpg_error (GPG_ERR_GENERAL);
    else if (EVP_MD_CTX_reset (ctx) != 1
             || EVP_DigestVerifyInit (ctx, NULL, NULL, NULL, key) != 1
             || EVP_DigestVerify (ctx, sig, siglen, digest, digestlen) != 1)
      err = gpg_error (GPG_ERR_BAD_SIGNATURE);
    else
      err = gcry_sexp_build (r_sig, NULL, "(sig-val(slh-dsa(s %b)))",
                             (int)siglen, sig);

  leave:
    xfree (sig);
    gcry_sexp_release (pub);
    gcry_sexp_release (sec);
    EVP_MD_CTX_free (ctx);
    EVP_PKEY_free (key);
    return err;
  }
#else
  (void)skey;
  (void)digest;
  (void)digestlen;
  return gpg_error (GPG_ERR_PUBKEY_ALGO);
#endif
}
