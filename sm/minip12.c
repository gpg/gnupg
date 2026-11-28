/* minip12.c - A minimal pkcs-12 implementation.
 * Copyright (C) 2002, 2003, 2004, 2006, 2011 Free Software Foundation, Inc.
 * Copyright (C) 2014 Werner Koch
 * Copyright (C) 2022-2024, 2026 g10 Code GmbH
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
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* References:
 * RFC-7292 - PKCS #12: Personal Information Exchange Syntax v1.1
 * RFC-8351 - The PKCS #8 EncryptedPrivateKeyInfo Media Type
 * RFC-5958 - Asymmetric Key Packages
 * RFC-3447 - PKCS  #1: RSA Cryptography Specifications Version 2.1
 * RFC-5915 - Elliptic Curve Private Key Structure
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gcrypt.h>
#include <errno.h>

#include <ksba.h>

#include "../common/util.h"
#include "../common/logging.h"
#include "../common/utf8conv.h"
#include "../common/tlv.h"
#include "../common/openpgpdefs.h" /* Only for openpgp_curve_to_oid.  */
#include "minip12.h"

#ifndef DIM
#define DIM(v)		     (sizeof(v)/sizeof((v)[0]))
#endif


static unsigned char const oid_data[9] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
static unsigned char const oid_encryptedData[9] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06 };
static unsigned char const oid_pkcs_12_keyBag[11] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x01 };
static unsigned char const oid_pkcs_12_pkcs_8ShroudedKeyBag[11] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x02 };
static unsigned char const oid_pkcs_12_CertBag[11] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x03 };
static unsigned char const oid_pkcs_12_CrlBag[11] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x04 };

static unsigned char const oid_pbeWithSHAAnd3_KeyTripleDES_CBC[10] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x03 };
static unsigned char const oid_pbeWithSHAAnd40BitRC2_CBC[10] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x06 };
static unsigned char const oid_x509Certificate_for_pkcs_12[10] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01 };

static unsigned char const oid_pkcs5PBKDF2[9] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C };
static unsigned char const oid_pkcs5PBES2[9] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D };
static unsigned char const oid_aes128_CBC[9] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02 };
static unsigned char const oid_aes256_CBC[9] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A };

static unsigned char const oid_hmacWithSHA1[8] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x07 };
static unsigned char const oid_hmacWithSHA224[8] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x08 };
static unsigned char const oid_hmacWithSHA256[8] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09 };
static unsigned char const oid_hmacWithSHA384[8] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0A };
static unsigned char const oid_hmacWithSHA512[8] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0B };

static unsigned char const oid_rsaEncryption[9] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static unsigned char const oid_pcPublicKey[7] = {
  0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };

static unsigned char const data_mactemplate[51] = {
  0x30, 0x31, 0x30, 0x21, 0x30, 0x09, 0x06, 0x05,
  0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
  0x14, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0x04, 0x08, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
  0x02, 0x08, 0x00 };
#define DATA_MACTEMPLATE_MAC_OFF 17
#define DATA_MACTEMPLATE_SALT_OFF 39

/* Note that the BMP String in this template reads:
 * "GnuPG exported certificate ffffffff"  */
static unsigned char const data_attrtemplate[106] = {
  0x31, 0x7c, 0x30, 0x55, 0x06, 0x09, 0x2a, 0x86,
  0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14, 0x31,
  0x48, 0x1e, 0x46, 0x00, 0x47, 0x00, 0x6e, 0x00,
  0x75, 0x00, 0x50, 0x00, 0x47, 0x00, 0x20, 0x00,
  0x65, 0x00, 0x78, 0x00, 0x70, 0x00, 0x6f, 0x00,
  0x72, 0x00, 0x74, 0x00, 0x65, 0x00, 0x64, 0x00,
  0x20, 0x00, 0x63, 0x00, 0x65, 0x00, 0x72, 0x00,
  0x74, 0x00, 0x69, 0x00, 0x66, 0x00, 0x69, 0x00,
  0x63, 0x00, 0x61, 0x00, 0x74, 0x00, 0x65, 0x00,
  0x20, 0x00, 0x66, 0x00, 0x66, 0x00, 0x66, 0x00,
  0x66, 0x00, 0x66, 0x00, 0x66, 0x00, 0x66, 0x00,
  0x66, 0x30, 0x23, 0x06, 0x09, 0x2a, 0x86, 0x48,
  0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15, 0x31, 0x16,
  0x04, 0x14 }; /* Need to append SHA-1 digest. */
#define DATA_ATTRTEMPLATE_KEYID_OFF 73

struct buffer_s
{
  unsigned char *buffer;
  size_t length;
};


/* Parser communication object.  */
struct p12_parse_ctx_s
{
  /* The callback for parsed certificates and its arg.  */
  void (*certcb)(void*, const unsigned char*, size_t);
  void *certcbarg;

  /* The supplied parseword.  */
  const char *password;

  /* Set to true if the password was wrong.  */
  int badpass;

  /* Malloced name of the curve.  */
  char *curve;

  /* Malloced decimal dotted OID of the algorithm.  This is used for
   * composite algorithms.  */
  char *algooid;

  /* The private key as an MPI array terminated by a NULL entry.   */
  gcry_mpi_t *privatekey;

  /* A second private key as an MPI array terminated by a NULL entry.  */
  gcry_mpi_t *privatekey2;
};


static int opt_verbose, opt_debug;





void
p12_set_verbosity (int verbose, int debug)
{
  opt_verbose = !!verbose;
  opt_debug   = !!debug;
  if (opt_debug)
    opt_verbose = 1;
}


static void
dump_to_file (const void *s, size_t n, const char *name)
{
  FILE *fp;
  char fname[100];
  static int fcount;

  if (opt_debug && getenv ("GPGSM_DUMP_P12_DATA"))
    {
      snprintf (fname, sizeof fname, "tmp-p12-%03d-%s", ++fcount, name);
      log_debug ("dumping %zu bytes to '%s'\n", n, fname);
      fp = fopen (fname, "wb");
      if (!fp || fwrite (s, n, 1, fp) != 1)
        log_assert (!"fopen or fwrite failed");
      fclose (fp);
    }
}


static int
digest_algo_from_oid (unsigned char const *oid, size_t oidlen)
{
  int algo;

  if (oidlen == DIM(oid_hmacWithSHA1) &&
      !memcmp (oid, oid_hmacWithSHA1, oidlen))
    algo = GCRY_MD_SHA1;
  else if (oidlen == DIM(oid_hmacWithSHA224) &&
           !memcmp (oid, oid_hmacWithSHA224, oidlen))
    algo = GCRY_MD_SHA224;
  else if (oidlen == DIM(oid_hmacWithSHA256) &&
           !memcmp (oid, oid_hmacWithSHA256, oidlen))
    algo = GCRY_MD_SHA256;
  else if (oidlen == DIM(oid_hmacWithSHA384) &&
           !memcmp (oid, oid_hmacWithSHA384, oidlen))
    algo = GCRY_MD_SHA384;
  else if (oidlen == DIM(oid_hmacWithSHA512) &&
           !memcmp (oid, oid_hmacWithSHA512, oidlen))
    algo = GCRY_MD_SHA512;
  else
    algo = 0;
  return algo;
}


/* Wrapper around tlv_builder_add_ptr to add an OID.  When we
 * eventually put the whole tlv_builder stuff into Libksba, we can add
 * such a function there.  Right now we don't do this to avoid a
 * dependency on Libksba.  Function return 1 on error.  */
static int
builder_add_oid (tlv_builder_t tb, int class, const char *oid)
{
  gpg_error_t err;
  unsigned char *der;
  size_t derlen;

  err = ksba_oid_from_str (oid, &der, &derlen);
  if (err)
    {
      log_error ("%s: error converting '%s' to DER: %s\n",
                 __func__, oid, gpg_strerror (err));
      return 1;
    }

  tlv_builder_add_val (tb, class, TAG_OBJECT_ID, der, derlen);
  ksba_free (der);
  return 0;
}


/* Add and INTEGER with VALUE to TB.  Function returns 1 on error.  */
static void
builder_add_int (tlv_builder_t tb, unsigned int value)
{
  uint64_t v = value;
  unsigned char buf[1+8];  /* Note that value is 64 bits.  */
  unsigned int buflen;
  int i;

  for (buflen=0, i=7; i; i--)
    {
      buf[buflen] = (v >> (i*8));
      if (buflen || buf[buflen])
        buflen++;
    }
  buf[buflen] = v;  /* At least one byte  */
  buflen++;
  if ((buf[0] & 0x80)) /* Prepend a zero to make it a positive.  */
    {
      memmove (buf+1, buf, buflen);
      buf[0] = 0;
      buflen++;
    }

  tlv_builder_add_val (tb, 0, TAG_INTEGER, buf, buflen);
}


/* Add an BMP string to TB by assuming plain ascii in STRING.  Returns
 * 0 on sucess.  */
static int
builder_add_bmp_string (tlv_builder_t tb, const char *string)
{
  unsigned char *buf;
  size_t buflen;

  buf = xtrymalloc (strlen (string)*2);
  if (!buf)
    {
      log_error ("%s: malloc failed\n", __func__);
      return 1;
    }
  for (buflen=0; *string; string++)
    {
      buf[buflen++] = 0;
      buf[buflen++] = *string;
    }

  tlv_builder_add_val (tb, 0, TAG_BMP_STRING, buf, buflen);
  xfree (buf);
  return 0;
}




/* Wrapper around tlv_builder_add_ptr to add an MPI.  TAG may either
 * be OCTET_STRING or BIT_STRING.  When we eventually put the whole
 * tlv_builder stuff into Libksba, we can add such a function there.
 * Right now we don't do this to avoid a dependency on Libksba.
 * Function return 1 on error.  STRIP is a hack to remove the first
 * octet from the value. */
static int
builder_add_mpi (tlv_builder_t tb, int class, int tag, gcry_mpi_t mpi,
                 int strip)
{
  int returncode;
  gpg_error_t err;
  const unsigned char *s;
  unsigned char *freethis = NULL;
  unsigned char *freethis2 = NULL;
  unsigned int nbits;
  size_t n;

  if (gcry_mpi_get_flag (mpi, GCRYMPI_FLAG_OPAQUE))
    {
      s = gcry_mpi_get_opaque (mpi, &nbits);
      n = (nbits+7)/8;
    }
  else
    {
      err = gcry_mpi_aprint (GCRYMPI_FMT_USG, &freethis, &n, mpi);
      if (err)
        {
          log_error ("%s: error converting MPI: %s\n",
                     __func__, gpg_strerror (err));
          returncode = 1;
          goto leave;
        }
      s = freethis;
    }

  if (tag == TAG_BIT_STRING)
    {
      freethis2 = xtrymalloc_secure (n + 1);
      if (!freethis2)
        {
          err = gpg_error_from_syserror ();
          log_error ("%s: error converting MPI: %s\n",
                     __func__, gpg_strerror (err));
          returncode = 1;
          goto leave;
        }
      freethis2[0] = 0;
      memcpy (freethis2+1, s, n);
      s = freethis2;
      n++;
    }

  strip = !!strip;
  if (strip && n < 2)
    strip = 0;

  tlv_builder_add_val (tb, class, tag, s+strip, n-strip);
  returncode = 0;

 leave:
  xfree (freethis);
  xfree (freethis2);
  return returncode;
}


static int
string_to_key (int id, char *salt, size_t saltlen, int iter, const char *pw,
               int req_keylen, unsigned char *keybuf)
{
  int rc, i, j;
  gcry_md_hd_t md;
  gcry_mpi_t num_b1 = NULL;
  int pwlen;
  unsigned char hash[20], buf_b[64], buf_i[128], *p;
  size_t cur_keylen;
  size_t n;

  cur_keylen = 0;
  pwlen = strlen (pw);
  if (pwlen > 63/2)
    {
      log_error ("password too long\n");
      return -1;
    }

  if (saltlen < 8)
    {
      log_error ("salt too short\n");
      return -1;
    }

  /* Store salt and password in BUF_I */
  p = buf_i;
  for(i=0; i < 64; i++)
    *p++ = salt [i%saltlen];
  for(i=j=0; i < 64; i += 2)
    {
      *p++ = 0;
      *p++ = pw[j];
      if (++j > pwlen) /* Note, that we include the trailing zero */
        j = 0;
    }

  for (;;)
    {
      rc = gcry_md_open (&md, GCRY_MD_SHA1, 0);
      if (rc)
        {
          log_error ( "gcry_md_open failed: %s\n", gpg_strerror (rc));
          return rc;
        }
      for(i=0; i < 64; i++)
        gcry_md_putc (md, id);
      gcry_md_write (md, buf_i, 128);
      memcpy (hash, gcry_md_read (md, 0), 20);
      gcry_md_close (md);
      for (i=1; i < iter; i++)
        gcry_md_hash_buffer (GCRY_MD_SHA1, hash, hash, 20);

      for (i=0; i < 20 && cur_keylen < req_keylen; i++)
        keybuf[cur_keylen++] = hash[i];
      if (cur_keylen == req_keylen)
        {
          gcry_mpi_release (num_b1);
          return 0; /* ready */
        }

      /* need more bytes. */
      for(i=0; i < 64; i++)
        buf_b[i] = hash[i % 20];
      rc = gcry_mpi_scan (&num_b1, GCRYMPI_FMT_USG, buf_b, 64, &n);
      if (rc)
        {
          log_error ( "gcry_mpi_scan failed: %s\n", gpg_strerror (rc));
          return -1;
        }
      gcry_mpi_add_ui (num_b1, num_b1, 1);
      for (i=0; i < 128; i += 64)
        {
          gcry_mpi_t num_ij;

          rc = gcry_mpi_scan (&num_ij, GCRYMPI_FMT_USG, buf_i + i, 64, &n);
          if (rc)
            {
              log_error ( "gcry_mpi_scan failed: %s\n",
                       gpg_strerror (rc));
              return -1;
            }
          gcry_mpi_add (num_ij, num_ij, num_b1);
          gcry_mpi_clear_highbit (num_ij, 64*8);
          rc = gcry_mpi_print (GCRYMPI_FMT_USG, buf_i + i, 64, &n, num_ij);
          if (rc)
            {
              log_error ( "gcry_mpi_print failed: %s\n",
                          gpg_strerror (rc));
              return -1;
            }
          gcry_mpi_release (num_ij);
        }
    }
}


static int
set_key_iv (gcry_cipher_hd_t chd, char *salt, size_t saltlen, int iter,
            const char *pw, int keybytes)
{
  unsigned char keybuf[24];
  int rc;

  log_assert (keybytes == 5 || keybytes == 24);
  if (string_to_key (1, salt, saltlen, iter, pw, keybytes, keybuf))
    return -1;
  rc = gcry_cipher_setkey (chd, keybuf, keybytes);
  if (rc)
    {
      log_error ( "gcry_cipher_setkey failed: %s\n", gpg_strerror (rc));
      return -1;
    }

  if (string_to_key (2, salt, saltlen, iter, pw, 8, keybuf))
    return -1;
  rc = gcry_cipher_setiv (chd, keybuf, 8);
  if (rc)
    {
      log_error ("gcry_cipher_setiv failed: %s\n", gpg_strerror (rc));
      return -1;
    }
  return 0;
}


static int
set_key_iv_pbes2 (gcry_cipher_hd_t chd, char *salt, size_t saltlen, int iter,
                  const void *iv, size_t ivlen, const char *pw,
                  int cipher_algo, int digest_algo)
{
  unsigned char *keybuf;
  size_t keylen;
  int rc;

  keylen = gcry_cipher_get_algo_keylen (cipher_algo);
  if (!keylen)
    return -1;
  keybuf = gcry_malloc_secure (keylen);
  if (!keybuf)
    return -1;

  rc = gcry_kdf_derive (pw, strlen (pw),
                        GCRY_KDF_PBKDF2, digest_algo,
                        salt, saltlen, iter, keylen, keybuf);
  if (rc)
    {
      log_error ("gcry_kdf_derive failed: %s\n", gpg_strerror (rc));
      gcry_free (keybuf);
      return -1;
    }

  rc = gcry_cipher_setkey (chd, keybuf, keylen);
  gcry_free (keybuf);
  if (rc)
    {
      log_error ("gcry_cipher_setkey failed: %s\n", gpg_strerror (rc));
      return -1;
    }


  rc = gcry_cipher_setiv (chd, iv, ivlen);
  if (rc)
    {
      log_error ("gcry_cipher_setiv failed: %s\n", gpg_strerror (rc));
      return -1;
    }
  return 0;
}


static void
crypt_block (unsigned char *buffer, size_t length, char *salt, size_t saltlen,
             int iter, const void *iv, size_t ivlen,
             const char *pw, int cipher_algo, int digest_algo, int encrypt)
{
  gcry_cipher_hd_t chd;
  int rc;

  rc = gcry_cipher_open (&chd, cipher_algo, GCRY_CIPHER_MODE_CBC, 0);
  if (rc)
    {
      log_error ( "gcry_cipher_open failed: %s\n", gpg_strerror(rc));
      wipememory (buffer, length);
      return;
    }

  if ((cipher_algo == GCRY_CIPHER_AES128 || cipher_algo == GCRY_CIPHER_AES256)
      ? set_key_iv_pbes2 (chd, salt, saltlen, iter, iv, ivlen, pw,
                          cipher_algo, digest_algo)
      : set_key_iv (chd, salt, saltlen, iter, pw,
                    cipher_algo == GCRY_CIPHER_RFC2268_40? 5:24))
    {
      wipememory (buffer, length);
      goto leave;
    }

  rc = encrypt? gcry_cipher_encrypt (chd, buffer, length, NULL, 0)
              : gcry_cipher_decrypt (chd, buffer, length, NULL, 0);

  if (rc)
    {
      wipememory (buffer, length);
      log_error ("%scryption failed (%zu bytes): %s\n",
                 encrypt?"en":"de", length, gpg_strerror (rc));
      goto leave;
    }

 leave:
  gcry_cipher_close (chd);
}


/* Decrypt a block of data and try several encodings of the key.
   CIPHERTEXT is the encrypted data of size LENGTH bytes; PLAINTEXT is
   a buffer of the same size to receive the decryption result. SALT,
   SALTLEN, ITER and PW are the information required for decryption
   and CIPHER_ALGO is the algorithm id to use.  CHECK_FNC is a
   function called with the plaintext and used to check whether the
   decryption succeeded; i.e. that a correct passphrase has been
   given.  The function returns the length of the unpadded plaintext
   or 0 on error.  */
static size_t
decrypt_block (const void *ciphertext, unsigned char *plaintext, size_t length,
               char *salt, size_t saltlen,
               int iter, const void *iv, size_t ivlen,
               const char *pw, int cipher_algo, int digest_algo,
               int (*check_fnc) (const void *, size_t))
{
  static const char * const charsets[] = {
    "",   /* No conversion - use the UTF-8 passphrase direct.  */
    "ISO-8859-1",
    "ISO-8859-15",
    "ISO-8859-2",
    "ISO-8859-3",
    "ISO-8859-4",
    "ISO-8859-5",
    "ISO-8859-6",
    "ISO-8859-7",
    "ISO-8859-8",
    "ISO-8859-9",
    "KOI8-R",
    "IBM437",
    "IBM850",
    "EUC-JP",
    "BIG5",
    NULL
  };
  int charsetidx = 0;
  char *convertedpw = NULL;   /* Malloced and converted password or NULL.  */
  size_t convertedpwsize = 0; /* Allocated length.  */
  size_t plainlen = 0;

  for (charsetidx=0; charsets[charsetidx]; charsetidx++)
    {
      if (*charsets[charsetidx])
        {
          jnlib_iconv_t cd;
          const char *inptr;
          char *outptr;
          size_t inbytes, outbytes;

          if (!convertedpw)
            {
              /* We assume one byte encodings.  Thus we can allocate
                 the buffer of the same size as the original
                 passphrase; the result will actually be shorter
                 then.  */
              convertedpwsize = strlen (pw) + 1;
              convertedpw = gcry_malloc_secure (convertedpwsize);
              if (!convertedpw)
                {
                  log_info ("out of secure memory while"
                            " converting passphrase\n");
                  break; /* Give up.  */
                }
            }

          cd = jnlib_iconv_open (charsets[charsetidx], "utf-8");
          if (cd == (jnlib_iconv_t)(-1))
            continue;

          inptr = pw;
          inbytes = strlen (pw);
          outptr = convertedpw;
          outbytes = convertedpwsize - 1;
          if ( jnlib_iconv (cd, (const char **)&inptr, &inbytes,
                      &outptr, &outbytes) == (size_t)-1)
            {
              jnlib_iconv_close (cd);
              continue;
            }
          *outptr = 0;
          jnlib_iconv_close (cd);
          log_info ("decryption failed; trying charset '%s'\n",
                    charsets[charsetidx]);
        }
      memcpy (plaintext, ciphertext, length);
      crypt_block (plaintext, length, salt, saltlen, iter, iv, ivlen,
                   convertedpw? convertedpw:pw, cipher_algo, digest_algo, 0);
      dump_to_file (plaintext, length, "raw-decrypt");
      if (check_fnc (plaintext, length))
        {
          /* Strip the pkcs#7 padding.  */
          if (length)
            {
              int n, i;

              n = plaintext[length-1];
              if (n >= length || n > 16)
                log_info ("decryption failed; invalid padding size\n");
              else
                {
                  for (i=1; i < n; i++)
                    if (plaintext[length-i-1] != n)
                      break;
                  if (i < n)
                    log_info ("decryption failed; invalid padding octet\n");
                  else
                    plainlen = length - n;
                }
            }
          break; /* Decryption probably succeeded. */
        }
    }
  gcry_free (convertedpw);
  return plainlen;
}


/* Return true if the decryption of an bag_encrypted_data object has
   likely succeeded.  */
static int
bag_decrypted_data_p (const void *plaintext, size_t length)
{
  struct tag_info ti;
  const unsigned char *p = plaintext;
  size_t n = length;

  dump_to_file (p, n, "plain-data.der");

  if (tlv_parse_tag (&p, &n, &ti))
    return 0;
  if (ti.class || ti.tag != TAG_SEQUENCE)
    return 0;
  if (tlv_parse_tag (&p, &n, &ti))
    return 0;

  return 1;
}


static int
parse_bag_encrypted_data (struct p12_parse_ctx_s *ctx, tlv_parser_t tlv)
{
  gpg_error_t err = 0;
  const char *where;
  const unsigned char *oid;
  size_t oidlen;
  const unsigned char *data;
  size_t datalen;
  int intval;
  char salt[32];
  size_t saltlen;
  char iv[16];
  unsigned int iter;
  unsigned char *plain = NULL;
  int is_3des = 0;
  int is_pbes2 = 0;
  int is_aes256 = 0;
  int keyelem_count;
  tlv_parser_t tmptlv;
  int newtlv = 0;
  int loopcount;
  unsigned int startlevel, startlevel2;
  int digest_algo = GCRY_MD_SHA1;

  where = "bag.encryptedData";
  if (opt_verbose)
    log_info ("processing %s\n", where);

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_context_tag (tlv, &intval) || intval != 0 )
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  where = "bag.encryptedData.version";
  if (tlv_next (tlv))
    goto bailout;
  if ((err = tlv_expect_integer (tlv, &intval)))
    goto bailout;
  if (intval)
    {
      err = gpg_error (GPG_ERR_INV_VALUE);
      goto bailout;
    }

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  where = "bag.encryptedData.data";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_object_id (tlv, &oid, &oidlen))
    goto bailout;
  if (oidlen != DIM(oid_data) || memcmp (oid, oid_data, DIM(oid_data)))
    goto bailout;

  where = "bag.encryptedData.keyinfo";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_object_id (tlv, &oid, &oidlen))
    goto bailout;
  if (oidlen == DIM(oid_pbeWithSHAAnd40BitRC2_CBC)
      && !memcmp (oid, oid_pbeWithSHAAnd40BitRC2_CBC,
                  DIM(oid_pbeWithSHAAnd40BitRC2_CBC)))
    ;
  else if (oidlen == DIM(oid_pbeWithSHAAnd3_KeyTripleDES_CBC)
           && !memcmp (oid, oid_pbeWithSHAAnd3_KeyTripleDES_CBC,
                       DIM(oid_pbeWithSHAAnd3_KeyTripleDES_CBC)))
    is_3des = 1;
  else if (oidlen == DIM(oid_pkcs5PBES2)
           && !memcmp (oid, oid_pkcs5PBES2, oidlen))
    is_pbes2 = 1;
  else
    {
      err = gpg_error (GPG_ERR_UNKNOWN_ALGORITHM);
      goto bailout;
    }

  /*FIXME: This code is duplicated in parse_shrouded_key_bag.  */
  if (is_pbes2)
    {
      size_t parmlen;  /* Remaining length of the parameter sequence.  */

      where = "pkcs5PBES2-params";
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_object_id (tlv, &oid, &oidlen))
        goto bailout;
      if (oidlen != DIM(oid_pkcs5PBKDF2)
          || memcmp (oid, oid_pkcs5PBKDF2, oidlen))
        {
          err = gpg_error (GPG_ERR_INV_BER); /* Not PBKDF2.  */
          goto bailout;
        }

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;
      parmlen = tlv_parser_tag_length (tlv, 0);

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_octet_string (tlv, &data, &datalen))
        goto bailout;
      parmlen -= tlv_parser_tag_length (tlv, 1);
      if (datalen < 8 || datalen > sizeof salt)
        {
          log_info ("bad length of salt (%zu)\n", datalen);
          err = gpg_error (GPG_ERR_INV_LENGTH);
          goto bailout;
        }
      saltlen = datalen;
      memcpy (salt, data, saltlen);

      if (tlv_next (tlv))
        goto bailout;
      if ((err = tlv_expect_integer (tlv, &intval)))
        goto bailout;
      parmlen -= tlv_parser_tag_length (tlv, 1);
      if (!intval) /* Not a valid iteration count.  */
        {
          err = gpg_error (GPG_ERR_INV_VALUE);
          goto bailout;
        }
      iter = intval;

      /* Get the optional keyLength (we don't use it) */
      if (tlv_next (tlv))
        goto bailout;
      if (!tlv_expect_integer (tlv, &intval))
        parmlen -= tlv_parser_tag_length (tlv, 1);
      else
        tlv_parser_set_pending (tlv); /* Not an int - skip the next tlv_next */

      if (parmlen > 2)  /* There is the optional prf.  */
        {
          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_sequence (tlv))
            goto bailout;
          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_object_id (tlv, &oid, &oidlen))
            goto bailout;
          digest_algo = digest_algo_from_oid (oid, oidlen);
          if (!digest_algo)
            {
              gpgrt_log_printhex (oid, oidlen, "kdf digest algo:");
              err = gpg_error (GPG_ERR_DIGEST_ALGO);
              goto bailout;
            }
          if (opt_debug)
            log_debug ("kdf digest algo = %d\n", digest_algo);

          /* Read the optional Null tag.  */
          if (tlv_next (tlv))
            goto bailout;
          else if (!tlv_expect_null (tlv))
            ; /* NULL tag needs no skip.  */
          else
            tlv_parser_set_pending (tlv);
        }
      else
        digest_algo = GCRY_MD_SHA1;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_object_id (tlv, &oid, &oidlen))
        goto bailout;

      if (oidlen == DIM(oid_aes128_CBC)
          && !memcmp (oid, oid_aes128_CBC, oidlen))
        ;
      else if (oidlen == DIM(oid_aes256_CBC)
               && !memcmp (oid, oid_aes256_CBC, oidlen))
        is_aes256 = 1;
      else
        {
          gpgrt_log_printhex (oid, oidlen, "cipher algo:");
          err = gpg_error (GPG_ERR_CIPHER_ALGO);
          goto bailout;
        }

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_octet_string (tlv, &data, &datalen))
        goto bailout;
      if (datalen != sizeof iv)
        {
          err = gpg_error (GPG_ERR_INV_LENGTH);
          goto bailout; /* Bad IV.  */
        }
      memcpy (iv, data, datalen);
    }
  else
    {
      where = "rc2or3des-params";
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_octet_string (tlv, &data, &datalen))
        goto bailout;
      if (datalen < 8 || datalen > 20)
        {
          log_info ("bad length of salt (%zu) for 3DES\n", datalen);
          err = gpg_error (GPG_ERR_INV_LENGTH);
          goto bailout;
        }
      saltlen = datalen;
      memcpy (salt, data, saltlen);

      if (tlv_next (tlv))
        goto bailout;
      if ((err = tlv_expect_integer (tlv, &intval)))
        goto bailout;
      if (!intval)
        {
          err = gpg_error (GPG_ERR_INV_VALUE);
          goto bailout;
        }
      iter = intval;
    }

  where = "rc2or3desoraes-ciphertext";
  if (tlv_next_with_flag (tlv, TLV_PARSER_FLAG_T5793))
    goto bailout;

  if (tlv_expect_object (tlv, CLASS_CONTEXT, 0, &data, &datalen))
    goto bailout;
  dump_to_file (data, datalen, "raw-ciphertext");

  if (opt_verbose)
    log_info ("%zu bytes of %s encrypted text\n", datalen,
              is_pbes2?(is_aes256?"AES256":"AES128"):is_3des?"3DES":"RC2");

  plain = gcry_malloc_secure (datalen);
  if (!plain)
    {
      err = gpg_error_from_syserror ();
      log_error ("error allocating decryption buffer\n");
      goto bailout;
    }
  datalen = decrypt_block (data, plain, datalen, salt, saltlen, iter,
                 iv, is_pbes2?16:0, ctx->password,
                 is_pbes2 ? (is_aes256?GCRY_CIPHER_AES256:GCRY_CIPHER_AES128) :
                 is_3des  ? GCRY_CIPHER_3DES : GCRY_CIPHER_RFC2268_40,
                 digest_algo,
                 bag_decrypted_data_p);
  if (!datalen)
    {
      err = gpg_error (GPG_ERR_DECRYPT_FAILED);
      ctx->badpass = 1;  /* This is the most likely reason.  */
      goto bailout;
    }

  /* We do not need the TLV anymore and allocated a new one.  */
  where = "bag.encryptedData.decrypted-text";
  tmptlv = tlv_parser_new (plain, datalen, opt_debug? 2:0, tlv);
  if (!tmptlv)
    {
      err = gpg_error_from_syserror ();
      goto bailout;
    }
  tlv = tmptlv;
  newtlv = 1;

  if (tlv_next (tlv))
    {
      ctx->badpass = 1;
      goto bailout;
    }
  if (tlv_expect_sequence (tlv))
    {
      ctx->badpass = 1;
      goto bailout;
    }

  /* Loop over all certificates inside the bag. */
  loopcount = 0;
  startlevel = tlv_parser_level (tlv);
  while (!(err = tlv_next (tlv)) && tlv_parser_level (tlv) == startlevel)
    {
      int iscrlbag = 0;
      int iskeybag = 0;

      loopcount++;
      where = "certbag.nextcert";
      if (tlv_expect_sequence (tlv))
        goto bailout;

      where = "certbag.oid";
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_object_id (tlv, &oid, &oidlen))
        goto bailout;
      if (oidlen == DIM(oid_pkcs_12_CertBag)
          && !memcmp (oid, oid_pkcs_12_CertBag, DIM(oid_pkcs_12_CertBag)))
        ;
      else if (oidlen == DIM(oid_pkcs_12_CrlBag)
               && !memcmp (oid, oid_pkcs_12_CrlBag, DIM(oid_pkcs_12_CrlBag)))
        iscrlbag = 1;
      else if (oidlen == DIM(oid_pkcs_12_keyBag)
               && !memcmp (oid, oid_pkcs_12_keyBag, DIM(oid_pkcs_12_keyBag)))
        {
          /* The TrustedMIME plugin for MS Outlook started to create
             files with just one outer 3DES encrypted container and
             inside the certificates as well as the key. */
          iskeybag = 1;
        }
      else
        {
          gpgrt_log_printhex (oid, oidlen, "cert bag type OID:");
          err = gpg_error (GPG_ERR_NOT_IMPLEMENTED);
          goto bailout;
        }

      where = "certbag.before.certheader";
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_context_tag (tlv, &intval) || intval != 0 )
        goto bailout;

      if (iscrlbag)
        {
          log_info ("skipping unsupported crlBag\n");
        }
      else if (iskeybag && ctx->privatekey)
        {
          log_info ("one keyBag already processed; skipping this one\n");
        }
      else if (iskeybag)
        {
          if (opt_verbose)
            log_info ("processing simple keyBag\n");

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_sequence (tlv))
            goto bailout;

          if (tlv_next (tlv))
            goto bailout;
          if ((err = tlv_expect_integer (tlv, &intval)))
            goto bailout;
          if (intval)
            {
              err = gpg_error (GPG_ERR_INV_VALUE);
              goto bailout;
            }

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_sequence (tlv))
            goto bailout;

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_object_id (tlv, &oid, &oidlen))
            goto bailout;
          if (oidlen != DIM(oid_rsaEncryption)
              || memcmp (oid, oid_rsaEncryption, oidlen))
            {
              err = gpg_error (GPG_ERR_PUBKEY_ALGO);
              goto bailout;
            }

          /* We ignore the next octet string.  */
          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_octet_string (tlv, &data, &datalen))
            goto bailout;

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_sequence (tlv))
            goto bailout;

          if (ctx->privatekey)
            {
              err = gpg_error (GPG_ERR_DUP_VALUE);
              log_error ("a private key has already been received\n");
              goto bailout;
            }
          ctx->privatekey = gcry_calloc (10+1, sizeof *ctx->privatekey);
          if (!ctx->privatekey)
            {
              err = gpg_error_from_syserror ();
              log_error ("error allocating private key element array\n");
              goto bailout;
            }

          where = "reading.keybag.key-parameters";
          keyelem_count = 0;
          startlevel2 = tlv_parser_level (tlv);
          while (!(err = tlv_next (tlv)) && tlv_parser_level (tlv) == startlevel2)
            {
              if (keyelem_count >= 9)
                {
                  err = gpg_error (GPG_ERR_TOO_MANY);
                  goto bailout;
                }

              err = tlv_expect_mpinteger (tlv, !keyelem_count,
                                          ctx->privatekey+keyelem_count);
              if (!keyelem_count && gpg_err_code (err) == GPG_ERR_FALSE)
                ; /* Ignore the first value iff it is zero. */
              else if (err)
                {
                  log_error ("error parsing RSA key parameter %d: %s\n",
                             keyelem_count, gpg_strerror (err));
                  goto bailout;
                }
              if (opt_debug)
                log_debug ("RSA key parameter %d found\n", keyelem_count);
              keyelem_count++;
            }
          if (!err)
            tlv_parser_set_pending (tlv);
          else if (err && gpg_err_code (err) != GPG_ERR_EOF)
            goto bailout;
          err = 0;
        }
      else
        {
          if (opt_verbose)
            log_info ("processing certBag\n");

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_sequence (tlv))
            goto bailout;

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_object_id (tlv, &oid, &oidlen))
            goto bailout;
          if (oidlen != DIM(oid_x509Certificate_for_pkcs_12)
              || memcmp (oid, oid_x509Certificate_for_pkcs_12,
                         DIM(oid_x509Certificate_for_pkcs_12)))
            {
              err = gpg_error (GPG_ERR_UNSUPPORTED_CERT);
              goto bailout;
            }

          where = "certbag.before.octetstring";
          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_context_tag (tlv, &intval))
            goto bailout;
          if (intval)
            {
              err = gpg_error (GPG_ERR_BAD_BER);
              goto bailout;
            }

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_octet_string (tlv, &data, &datalen))
            goto bailout;

          /* Return the certificate. */
          if (ctx->certcb)
            ctx->certcb (ctx->certcbarg, data, datalen);
        }

      /* Skip the optional SET with the pkcs12 cert attributes. */
      where = "bag.attribute_set";
      err = tlv_next (tlv);
      if (err && gpg_err_code (err) == GPG_ERR_EOF)
        err = 0;
      else if (err)
        goto bailout;
      else if (!tlv_expect_set (tlv))
        {
          tlv_parser_skip (tlv);
          if (opt_verbose)
            log_info ("skipping %s\n", where);
        }
      else
        tlv_parser_set_pending (tlv);
    }
  if (!err)
    tlv_parser_set_pending (tlv);
  else if (err && gpg_err_code (err) != GPG_ERR_EOF)
    {
      if (!loopcount)  /* The first while(tlv_next) failed.  */
        ctx->badpass = 1;
      goto bailout;
    }
  err = 0;

 leave:
  if (newtlv)
    tlv_parser_release (tlv);
  gcry_free (plain);
  if (ctx->badpass)
    {
      /* Note, that the following string might be used by other programs
         to check for a bad passphrase; it should therefore not be
         translated or changed. */
      log_error ("possibly bad passphrase given\n");
    }
  return err;

 bailout:
  if (!err)
    err = gpg_error (GPG_ERR_GENERAL);
  log_error ("%s(%s): lvl=%u (%s): %s - %s\n",
             __func__, where,
             tlv_parser_level (tlv),
             tlv_parser_lastfunc (tlv),
             tlv_parser_lasterrstr (tlv),
             gpg_strerror (err));
  goto leave;
}


/* Return true if the decryption of a bag_data object has likely
   succeeded.  */
static int
bag_data_p (const void *plaintext, size_t length)
{
  struct tag_info ti;
  const unsigned char *p = plaintext;
  size_t n = length;

  dump_to_file (p, n, "plain-key.der");

  if (tlv_parse_tag (&p, &n, &ti) || ti.class || ti.tag != TAG_SEQUENCE)
    return 0;
  if (tlv_parse_tag (&p, &n, &ti) || ti.class || ti.tag != TAG_INTEGER
      || ti.length != 1 || *p)
    return 0;

  return 1;
}


static gpg_error_t
parse_shrouded_key_bag (struct p12_parse_ctx_s *ctx, tlv_parser_t tlv)
{
  gpg_error_t err = 0;
  const char *where;
  const unsigned char *oid;
  size_t oidlen;
  const unsigned char *data;
  size_t datalen;
  int intval;
  char salt[32];
  size_t saltlen;
  char iv[16];
  unsigned int iter;
  tlv_parser_t tmptlv = NULL;
  int newtlv = 0;  /* Counter which is true if the TLV must be released.  */
  unsigned char *plain = NULL;
  int is_pbes2 = 0;
  int is_aes256 = 0;
  int digest_algo = GCRY_MD_SHA1;
  gcry_mpi_t *privatekey;

  where = "shrouded_key_bag";
  if (opt_verbose)
    log_info ("processing %s\n", where);

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_context_tag (tlv, &intval) || intval != 0 )
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  where = "shrouded_key_bag.cipherinfo";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_object_id (tlv, &oid, &oidlen))
    goto bailout;

  if (oidlen == DIM(oid_pbeWithSHAAnd3_KeyTripleDES_CBC)
      && !memcmp (oid, oid_pbeWithSHAAnd3_KeyTripleDES_CBC,
                  DIM(oid_pbeWithSHAAnd3_KeyTripleDES_CBC)))
    ; /* Standard cipher.  */
  else if (oidlen == DIM(oid_pkcs5PBES2)
           && !memcmp (oid, oid_pkcs5PBES2, DIM(oid_pkcs5PBES2)))
    is_pbes2 = 1;
  else
    {
      err = gpg_error (GPG_ERR_UNKNOWN_ALGORITHM);
      goto bailout;
    }

  if (is_pbes2)
    {
      size_t parmlen;  /* Remaining length of the parameter sequence.  */

      where = "shrouded_key_bag.pkcs5PBES2-params";
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_object_id (tlv, &oid, &oidlen))
        goto bailout;
      if (!(oidlen == DIM(oid_pkcs5PBKDF2)
            && !memcmp (oid, oid_pkcs5PBKDF2, oidlen)))
        goto bailout; /* Not PBKDF2.  */

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;
      parmlen = tlv_parser_tag_length (tlv, 0);

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_octet_string (tlv, &data, &datalen))
        goto bailout;
      parmlen -= tlv_parser_tag_length (tlv, 1);
      if (datalen < 8 || datalen > sizeof salt)
        {
          log_info ("bad length of salt (%zu) for AES\n", datalen);
          err = gpg_error (GPG_ERR_INV_LENGTH);
          goto bailout;
        }
      saltlen = datalen;
      memcpy (salt, data, saltlen);

      if (tlv_next (tlv))
        goto bailout;
      if ((err = tlv_expect_integer (tlv, &intval)))
        goto bailout;
      parmlen -= tlv_parser_tag_length (tlv, 1);
      if (!intval) /* Not a valid iteration count.  */
        {
          err = gpg_error (GPG_ERR_INV_VALUE);
          goto bailout;
        }
      iter = intval;

      /* Get the optional keyLength (we don't use it) */
      if (tlv_next (tlv))
        goto bailout;
      if (!tlv_expect_integer (tlv, &intval))
        parmlen -= tlv_parser_tag_length (tlv, 1);
      else
        tlv_parser_set_pending (tlv); /* Not an int - skip the next tlv_next */

      if (parmlen > 2)  /* There is the optional prf.  */
        {
          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_sequence (tlv))
            goto bailout;
          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_object_id (tlv, &oid, &oidlen))
            goto bailout;
          digest_algo = digest_algo_from_oid (oid, oidlen);
          if (!digest_algo)
            {
              gpgrt_log_printhex (oid, oidlen, "kdf digest algo:");
              err = gpg_error (GPG_ERR_DIGEST_ALGO);
              goto bailout;
            }
          if (opt_debug)
            log_debug ("kdf digest algo = %d\n", digest_algo);

          /* Read the optional Null tag.  */
          if (tlv_next (tlv))
            goto bailout;
          else if (!tlv_expect_null (tlv))
            ; /* NULL tag needs no skip.  */
          else
            tlv_parser_set_pending (tlv);
        }
      else
        digest_algo = GCRY_MD_SHA1;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_object_id (tlv, &oid, &oidlen))
        goto bailout;
      if (oidlen == DIM(oid_aes128_CBC)
          && !memcmp (oid, oid_aes128_CBC, oidlen))
        ;
      else if (oidlen == DIM(oid_aes256_CBC)
               && !memcmp (oid, oid_aes256_CBC, oidlen))
        is_aes256 = 1;
      else
        {
          gpgrt_log_printhex (oid, oidlen, "cipher is:");
          err = gpg_error (GPG_ERR_CIPHER_ALGO);
          goto bailout;
        }

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_octet_string (tlv, &data, &datalen))
        goto bailout;
      if (datalen != sizeof iv)
        goto bailout; /* Bad IV.  */
      memcpy (iv, data, datalen);
    }
  else
    {
      where = "shrouded_key_bag.3des-params";
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_octet_string (tlv, &data, &datalen))
        goto bailout;
      if (opt_debug)
        log_printhex (data, datalen, "%s: salt", __func__);

      if (datalen < 8 || datalen > 20)
        {
          log_info ("bad length of salt (%zu) for 3DES\n", datalen);
          err = gpg_error (GPG_ERR_INV_LENGTH);
          goto bailout;
        }
      saltlen = datalen;
      memcpy (salt, data, saltlen);

      if (tlv_next (tlv))
        goto bailout;
      if ((err = tlv_expect_integer (tlv, &intval)))
        goto bailout;
      if (!intval)
        {
          err = gpg_error (GPG_ERR_INV_VALUE);
          goto bailout;
        }
      iter = intval;
    }

  where = "shrouded_key_bag.3desoraes-ciphertext";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_octet_string (tlv, &data, &datalen))
    goto bailout;

  if (opt_verbose)
    log_info ("%zu bytes of %s encrypted text\n",
              datalen, is_pbes2? (is_aes256?"AES256":"AES128"):"3DES");

  plain = gcry_malloc_secure (datalen);

  if (!plain)
    {
      err = gpg_error_from_syserror ();
      log_error ("error allocating decryption buffer\n");
      goto bailout;
    }
  datalen = decrypt_block (data, plain, datalen, salt, saltlen, iter,
                 iv, is_pbes2? 16:0, ctx->password,
                 is_pbes2 ? (is_aes256?GCRY_CIPHER_AES256:GCRY_CIPHER_AES128)
                          : GCRY_CIPHER_3DES,
                 digest_algo,
                 bag_data_p);
  if (!datalen)
    {
      err = gpg_error (GPG_ERR_DECRYPT_FAILED);
      ctx->badpass = 1;
      goto bailout;
    }

  /* We do not need the TLV anymore and allocated a new one.  */
  where = "shrouded_key_bag.decrypted-text";
  tmptlv = tlv_parser_new (plain, datalen, opt_debug? 2:0, tlv);
  if (!tmptlv)
    {
      err = gpg_error_from_syserror ();
      goto bailout;
    }
  tlv = tmptlv;
  newtlv++;
  if (opt_debug)
    log_debug ("new parser context\n");

  if (tlv_next (tlv))
    {
      ctx->badpass = 1;
      goto bailout;
    }
  if (tlv_expect_sequence (tlv))
    {
      ctx->badpass = 1;
      goto bailout;
    }

  if (tlv_next (tlv))
    {
      ctx->badpass = 1;
      goto bailout;
    }
  if ((err = tlv_expect_integer (tlv, &intval)))
    {
      ctx->badpass = 1;
      goto bailout;
    }
  if (intval)
    {
      ctx->badpass = 1;
      err = gpg_error (GPG_ERR_INV_VALUE);
      goto bailout;
    }

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_object_id (tlv, &oid, &oidlen))
    goto bailout;
  if (oidlen == DIM(oid_rsaEncryption)
      && !memcmp (oid, oid_rsaEncryption, oidlen))
    {
      if (opt_debug)
        log_debug ("RSA parameters\n");

      /* Read the optional Null tag.  */
      if (tlv_next (tlv))
        goto bailout;
      else if (!tlv_expect_null (tlv))
        ; /* NULL tag needs no skip.  */
      else
        tlv_parser_set_pending (tlv);
    }
  else if (oidlen == DIM(oid_pcPublicKey)
           && !memcmp (oid, oid_pcPublicKey, oidlen))
    {
      /* See RFC-5915 for the format.  */
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_object_id (tlv, &oid, &oidlen))
        goto bailout;
      ksba_free (ctx->curve);
      ctx->curve = ksba_oid_to_str (oid, oidlen);
      if (!ctx->curve)
        {
          err = gpg_error (GPG_ERR_INV_OID_STRING);
          goto bailout;
        }
      if (opt_debug)
        log_debug ("OID of curve is: %s\n", ctx->curve);
    }
  else if (oidlen == 8 && !memcmp (oid, "\x2b\x06\x01\x05\x05\x07\x06", 7)
           && oid[7] >= 58 && oid[7] < 66 && oid[7] != 62)
    {
      /* These are id-MLKEM*-*-SHA3-256 with the exception of those
       * with RSA as traditional algorithm.  */
      ctx->algooid = ksba_oid_to_str (oid, oidlen);
      if (!ctx->algooid)
        {
          err = gpg_error (GPG_ERR_INV_OID_STRING);
          goto bailout;
        }
      if (opt_debug)
        log_debug ("MLKEM parameters (%s)\n", ctx->algooid);

    }
  else /* Unknown key format */
    {
      gpgrt_log_printhex (oid, oidlen, "key format OID:");
      err = gpg_error (GPG_ERR_NOT_IMPLEMENTED);
      goto bailout;
    }

  /* An octet string to encapsulate the key elements.  */
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_octet_string (tlv, &data, &datalen))
    goto bailout;

  if (ctx->algooid)  /* The composite MLKEM case.  */
    {
      if (ctx->privatekey)
        {
          err = gpg_error (GPG_ERR_DUP_VALUE);
          log_error ("a private key has already been received\n");
          goto bailout;
        }
      ctx->privatekey = gcry_calloc (2, sizeof *privatekey);
      if (!ctx->privatekey)
        {
          err = gpg_error_from_syserror ();
          log_error ("error allocating privatekey element array\n");
          goto bailout;
        }
      ctx->privatekey[0] = gcry_mpi_set_opaque_copy (NULL, data, 8*datalen);
      if (!ctx->privatekey[0])
        {
          err = gpg_error_from_syserror ();
          log_error ("error allocating privatekey MPI\n");
          goto bailout;
        }
    }
  else /* Further parsing required */
    {
      tmptlv = tlv_parser_new (data, datalen, opt_debug? 2:0, tlv);
      if (!tmptlv)
        {
          err = gpg_error_from_syserror ();
          goto bailout;
        }
      tlv = tmptlv;
      newtlv++;
      data = NULL;
      if (opt_debug)
        log_debug ("new parser context\n");

      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_sequence (tlv))
        goto bailout;

      if (ctx->privatekey2)
        {
          err = gpg_error (GPG_ERR_DUP_VALUE);
          log_error ("two private keys have already been received\n");
          goto bailout;
        }
      privatekey = gcry_calloc (10+1, sizeof *privatekey);
      if (!privatekey)
        {
          err = gpg_error_from_syserror ();
          log_error ("error allocating privatekey element array\n");
          goto bailout;
        }
      if (ctx->privatekey)
        {
          log_info ("a private key has already been received"
                    " - reading second\n");
          ctx->privatekey2 = privatekey;
        }
      else
        ctx->privatekey = privatekey;

      where = "shrouded_key_bag.reading.key-parameters";
      if (ctx->curve)  /* ECC case.  */
        {
          if (tlv_next (tlv))
            goto bailout;
          if ((err = tlv_expect_integer (tlv, &intval)))
            goto bailout;
          if (intval != 1)
            {
              err = gpg_error (GPG_ERR_INV_VALUE);
              log_error ("error parsing private ecPublicKey parameter: %s\n",
                         "bad version");
              goto bailout;
            }

          if (tlv_next (tlv))
            goto bailout;
          if (tlv_expect_octet_string (tlv, &data, &datalen))
            goto bailout;
          if (opt_debug)
            log_printhex (data, datalen, "ecc q=");
          err = gcry_mpi_scan (privatekey, GCRYMPI_FMT_USG,
                               data, datalen, NULL);
          if (err)
            {
              log_error ("error parsing key parameter: %s\n",
                         gpg_strerror (err));
              goto bailout;
            }
        }
      else  /* RSA case */
        {
          int keyelem_count = 0;
          int firstparam = 1;
          unsigned int startlevel = tlv_parser_level (tlv);

          while (!(err = tlv_next (tlv))
                 && tlv_parser_level (tlv) == startlevel)
            {
              if (keyelem_count >= 9)
                {
                  err = gpg_error (GPG_ERR_TOO_MANY);
                  goto bailout;
                }

              err = tlv_expect_mpinteger (tlv, firstparam,
                                          privatekey+keyelem_count);
              if (firstparam && gpg_err_code (err) == GPG_ERR_FALSE)
                ; /* Ignore the first value iff it is zero. */
              else if (err)
                {
                  log_error ("error parsing RSA key parameter %d: %s\n",
                             keyelem_count, gpg_strerror (err));
                  goto bailout;
                }
              else
                {
                  if (opt_debug)
                    log_debug ("RSA key parameter %d found\n", keyelem_count);
                  keyelem_count++;
                }
              firstparam = 0;
            }
          if (!err)
            tlv_parser_set_pending (tlv);
          else if (err && gpg_err_code (err) != GPG_ERR_EOF)
            goto bailout;
          err = 0;
        }

      if (opt_debug)
        log_debug ("restoring parser context\n");
      tlv = tlv_parser_release (tlv);
      log_assert (tlv);
      newtlv--;
    }

  where = "shrouded_key_bag.attribute_set";
  /* Check for an optional set of attributes.  */
  err = tlv_next (tlv);
  if (err && gpg_err_code (err) == GPG_ERR_EOF)
    err = 0;
  else if (err)
    goto bailout;
  else if (!tlv_expect_set (tlv))
    {
      tlv_parser_skip (tlv);
      if (opt_verbose)
        log_info ("skipping %s\n", where);
    }
  else
    tlv_parser_set_pending (tlv);


 leave:
  gcry_free (plain);
  while (newtlv)
    {
      tlv = tlv_parser_release (tlv);
      newtlv--;
      if (opt_debug)
        log_debug ("parser context released\n");
    }
  return err;

 bailout:
  if (!err)
    err = gpg_error (GPG_ERR_GENERAL);
  log_error ("%s(%s): lvl=%u (%s): %s - %s\n",
             __func__, where,
             tlv_parser_level (tlv),
             tlv_parser_lastfunc (tlv),
             tlv_parser_lasterrstr (tlv),
             gpg_strerror (err));
  goto leave;
}


static gpg_error_t
parse_cert_bag (struct p12_parse_ctx_s *ctx, tlv_parser_t tlv)
{
  gpg_error_t err = 0;
  const char *where;
  int intval;
  const unsigned char *oid;
  size_t oidlen;
  const unsigned char *data;
  size_t datalen;

  if (opt_verbose)
    log_info ("processing certBag\n");

  /* Expect:
   *  [0]
   *    SEQUENCE
   *      OBJECT IDENTIFIER pkcs-12-certBag
   */
  where = "certbag.before.certheader";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_context_tag (tlv, &intval))
    goto bailout;
  if (intval)
    {
      err = gpg_error (GPG_ERR_INV_VALUE);
      goto bailout;
    }

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_object_id (tlv, &oid, &oidlen))
    goto bailout;
  if (oidlen != DIM(oid_x509Certificate_for_pkcs_12)
      || memcmp (oid, oid_x509Certificate_for_pkcs_12, oidlen))
    goto bailout;


  /* Expect:
   *  [0]
   *    OCTET STRING encapsulates -- the certificates
   */
  where = "certbag.before.octetstring";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_context_tag (tlv, &intval) || intval != 0 )
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_octet_string (tlv, &data, &datalen))
    goto bailout;

  /* Return the certificate from the octet string. */
  if (ctx->certcb)
     ctx->certcb (ctx->certcbarg, data, datalen);

  /* Expect optional:
   *  SET
   *    SEQUENCE  -- we actually ignore this.
   */
  where = "certbag.attribute_set";
  /* Check for an optional set of attributes.  */
  err = tlv_next (tlv);
  if (err && gpg_err_code (err) == GPG_ERR_EOF)
    err = 0;
  else if (err)
    goto bailout;
  else if (!tlv_expect_set (tlv))
    {
      tlv_parser_skip (tlv);
      if (opt_verbose)
        log_info ("skipping %s\n", where);
    }
  else
    tlv_parser_set_pending (tlv);

 leave:
  return err;

 bailout:
  log_error ("%s(%s): lvl=%u (%s): %s - %s\n",
             __func__, where,
             tlv_parser_level (tlv),
             tlv_parser_lastfunc (tlv),
             tlv_parser_lasterrstr (tlv),
             gpg_strerror (err));
  if (!err)
    err = gpg_error (GPG_ERR_GENERAL);
  goto leave;
}


static gpg_error_t
parse_bag_data (struct p12_parse_ctx_s *ctx, tlv_parser_t tlv)
{
  gpg_error_t err = 0;
  const char *where;
  int intval;
  const unsigned char *oid;
  size_t oidlen;
  unsigned int startlevel;
  const unsigned char *data;
  size_t datalen;
  tlv_parser_t tmptlv;
  int newtlv = 0;  /* True if the TLV must be released.  */

  if (opt_verbose)
    log_info ("processing bag data\n");

  /* Expect:
   * [0]
   *   OCTET STRING, encapsulates
   */
  where = "data";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_context_tag (tlv, &intval) || intval != 0 )
    goto bailout;

  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_octet_string (tlv, &data, &datalen))
    goto bailout;

  tmptlv = tlv_parser_new (data, datalen, opt_debug? 2:0, tlv);
  if (!tmptlv)
    {
      err = gpg_error_from_syserror ();
      goto bailout;
    }
  tlv = tmptlv;
  newtlv = 1;
    data = NULL;
  if (opt_debug)
    log_debug ("new parser context for embedded octet string\n");

  /* Expect:
   * SEQUENCE
   */
  where = "data.outerseqs";
  if (tlv_next (tlv))
    goto bailout;
  if (tlv_expect_sequence (tlv))
    goto bailout;

  startlevel = tlv_parser_level (tlv);
  tlv_parser_dump_state ("data.outerseqs", "beginloop", tlv);
  while (!(err = tlv_next (tlv)) && tlv_parser_level (tlv) == startlevel)
    {
      /* Expect:
       * SEQUENCE
       */
      where = "data.innerseqs";
      if (tlv_expect_sequence (tlv))
        goto bailout;

      /* Expect:
       * OBJECT IDENTIFIER
       */
      where = "data.oid";
      if (tlv_next (tlv))
        goto bailout;
      if (tlv_expect_object_id (tlv, &oid, &oidlen))
        goto bailout;

      /* Divert to the actual parser.  */
      if (oidlen == DIM(oid_pkcs_12_pkcs_8ShroudedKeyBag)
          && !memcmp (oid, oid_pkcs_12_pkcs_8ShroudedKeyBag,
                      DIM(oid_pkcs_12_pkcs_8ShroudedKeyBag)))
        {
          if ((err = parse_shrouded_key_bag (ctx, tlv)))
            goto bailout;
        }
      else if (oidlen == DIM(oid_pkcs_12_CertBag)
                && !memcmp (oid, oid_pkcs_12_CertBag, DIM(oid_pkcs_12_CertBag)))
        {
          if ((err = parse_cert_bag (ctx, tlv)))
            goto bailout;
        }
      else
        {
          tlv_parser_skip (tlv);
          log_info ("unknown inner data type - skipped\n");
        }
    }
  tlv_parser_dump_state ("data.outerseqs", "endloop", tlv);
  if (!err)
    tlv_parser_set_pending (tlv);
  else if (err && gpg_err_code (err) != GPG_ERR_EOF)
    goto bailout;
  err = 0;

 leave:
  if (newtlv)
    {
      tlv_parser_release (tlv);
      if (opt_debug)
        log_debug ("parser context released\n");
    }
  return err;

 bailout:
  if (!err)
    err = gpg_error (GPG_ERR_GENERAL);
  log_error ("%s(%s): lvl=%u (%s): %s - %s\n",
             __func__, where,
             tlv_parser_level (tlv),
             tlv_parser_lastfunc (tlv),
             tlv_parser_lasterrstr (tlv),
             gpg_strerror (err));
  goto leave;
}


/* Parse a PKCS12 object and return an array of MPI representing the
   secret key parameters.  This is a very limited implementation in
   that it is only able to look for 3DES encoded encryptedData and
   tries to extract the first private key object it finds.  In case of
   an error NULL is returned. CERTCB and CERTCBARG are used to pass
   X.509 certificates back to the caller.  If R_CURVE is not NULL and
   an ECC key was found the OID of the curve is stored there.  If
   R_ALGOOID is not NULL and a composite MLKEM keywas found, the algo
   OID is stored there.  */
gcry_mpi_t *
p12_parse (const unsigned char *buffer, size_t length, const char *pw,
           void (*certcb)(void*, const unsigned char*, size_t),
           void *certcbarg, int *r_badpass, char **r_curve, char **r_algooid)
{
  gpg_error_t err;
  const char *where = "";
  tlv_parser_t tlv;
  struct p12_parse_ctx_s ctx = { NULL };
  const unsigned char *oid;
  size_t oidlen;
  int intval;
  unsigned int startlevel;
  int i;
  const unsigned char *data;
  size_t datalen;
  tlv_parser_t tmptlv;
  int newtlv = 0;  /* True if the TLV must be released.  */

  *r_badpass = 0;

  ctx.certcb = certcb;
  ctx.certcbarg = certcbarg;
  ctx.password = pw;

  tlv = tlv_parser_new (buffer, length, opt_debug? 2:0, 0);
  if (!tlv)
    {
      err = gpg_error_from_syserror ();
      goto bailout;
    }

  where = "pfx";
  if ((err = tlv_next (tlv)))
    goto bailout;
  if ((err = tlv_expect_sequence (tlv)))
    goto bailout;

  where = "pfxVersion";
  if ((err = tlv_next (tlv)))
    goto bailout;
  if ((err = tlv_expect_integer (tlv, &intval)) || intval != 3)
    goto bailout;

  where = "authSave";
  if ((err = tlv_next (tlv)))
    goto bailout;
  if ((err = tlv_expect_sequence (tlv)))
    goto bailout;

  if ((err = tlv_next (tlv)))
    goto bailout;
  if ((err = tlv_expect_object_id (tlv, &oid, &oidlen)))
    goto bailout;
  if (oidlen != DIM(oid_data) || memcmp (oid, oid_data, DIM(oid_data)))
    {
      err = gpg_error (GPG_ERR_INV_OBJ);
      goto bailout;
    }

  if ((err = tlv_next (tlv)))
    goto bailout;
  if ((err = tlv_expect_context_tag (tlv, &intval)) || intval != 0 )
    goto bailout;

  if ((err = tlv_next (tlv)))
    goto bailout;
  if ((err = tlv_expect_octet_string (tlv, &data, &datalen)))
    goto bailout;

  tmptlv = tlv_parser_new (data, datalen, opt_debug? 2:0, tlv);
  if (!tmptlv)
    {
      err = gpg_error_from_syserror ();
      goto bailout;
    }
  tlv = tmptlv;
  newtlv = 1;
  data = NULL;

  if (opt_debug)
    log_debug ("new parser context for embedded octet string\n");

  where = "bags";
  if ((err = tlv_next (tlv)))
    goto bailout;
  if ((err = tlv_expect_sequence (tlv)))
    goto bailout;

  startlevel = tlv_parser_level (tlv);
  tlv_parser_dump_state ("bags", "beginloop", tlv);
  while (!(err = tlv_next (tlv)) && tlv_parser_level (tlv) == startlevel)
    {
      where = "bag-sequence";
      tlv_parser_dump_state (where, NULL, tlv);
      if ((err = tlv_expect_sequence (tlv)))
        goto bailout;

      if ((err = tlv_next (tlv)))
        goto bailout;
      if ((err = tlv_expect_object_id (tlv, &oid, &oidlen)))
        goto bailout;

      if (oidlen == DIM(oid_encryptedData)
          && !memcmp (oid, oid_encryptedData, DIM(oid_encryptedData)))
        {
          where = "bag.encryptedData";
          if ((err=parse_bag_encrypted_data (&ctx, tlv)))
            goto bailout;
        }
      else if (oidlen == DIM(oid_data)
               && !memcmp (oid, oid_data, DIM(oid_data)))
        {
          where = "bag.data";
          if ((err=parse_bag_data (&ctx, tlv)))
            goto bailout;
        }
      else if (oidlen == DIM(oid_pkcs_12_pkcs_8ShroudedKeyBag)
          && !memcmp (oid, oid_pkcs_12_pkcs_8ShroudedKeyBag,
                      DIM(oid_pkcs_12_pkcs_8ShroudedKeyBag)))
        {
          where = "bag.shroudedkeybag";
          if ((err = parse_shrouded_key_bag (&ctx, tlv)))
            goto bailout;
        }
      else
        {
          tlv_parser_skip (tlv);
          log_info ("unknown outer bag type - skipped\n");
        }
    }
  tlv_parser_dump_state ("bags", "endloop", tlv);
  if (!err)
    tlv_parser_set_pending (tlv);
  else if (err && gpg_err_code (err) != GPG_ERR_EOF)
    goto bailout;
  err = 0;

  if (newtlv)
    {
      tlv = tlv_parser_release (tlv);
      if (opt_debug)
        log_debug ("parser context released\n");
    }
  tlv_parser_release (tlv);
  if (r_curve)
    *r_curve = ctx.curve;
  else
    gcry_free (ctx.curve);

  if (r_algooid)
    *r_algooid = ctx.algooid;
  else
    gcry_free (ctx.algooid);

  /* We have no way yet to return the second private key.  */
  if (ctx.privatekey2)
    {
      for (i=0; ctx.privatekey2[i]; i++)
        gcry_mpi_release (ctx.privatekey2[i]);
      gcry_free (ctx.privatekey2);
      ctx.privatekey2 = NULL;
    }

  return ctx.privatekey;

 bailout:
  if (newtlv)
    {
      tlv = tlv_parser_release (tlv);
      if (opt_debug)
        log_debug ("parser context released\n");
    }
  *r_badpass = ctx.badpass;
  log_error ("%s(%s): @%04zu lvl=%u %s: %s - %s\n",
             __func__, where,
             tlv_parser_offset (tlv),
             tlv_parser_level (tlv),
             tlv_parser_lastfunc (tlv),
             tlv_parser_lasterrstr (tlv),
             gpg_strerror (err));
  if (ctx.privatekey)
    {
      for (i=0; ctx.privatekey[i]; i++)
        gcry_mpi_release (ctx.privatekey[i]);
      gcry_free (ctx.privatekey);
      ctx.privatekey = NULL;
    }
  if (ctx.privatekey2)
    {
      for (i=0; ctx.privatekey2[i]; i++)
        gcry_mpi_release (ctx.privatekey2[i]);
      gcry_free (ctx.privatekey2);
      ctx.privatekey2 = NULL;
    }
  tlv_parser_release (tlv);
  gcry_free (ctx.curve);
  gcry_free (ctx.algooid);
  if (r_curve)
    *r_curve = NULL;
  if (r_algooid)
    *r_algooid = NULL;
  return NULL;
}


/* Free the parameters as returned by p12_parse.  */
void
p12_parse_free_kparms (gcry_mpi_t *kparms)
{
  int i;

  if (kparms)
    {
      for (i=0; kparms[i]; i++)
        gcry_mpi_release (kparms[i]);
      gcry_free (kparms);
    }
}




static size_t
compute_tag_length (size_t n)
{
  int needed = 0;

  if (n < 128)
    needed += 2; /* tag and one length byte */
  else if (n < 256)
    needed += 3; /* tag, number of length bytes, 1 length byte */
  else if (n < 65536)
    needed += 4; /* tag, number of length bytes, 2 length bytes */
  else
    {
      log_error ("object too larger to encode\n");
      return 0;
    }
  return needed;
}

static unsigned char *
store_tag_length (unsigned char *p, int tag, size_t n)
{
  if (tag == TAG_SEQUENCE)
    tag |= 0x20; /* constructed */

  *p++ = tag;
  if (n < 128)
    *p++ = n;
  else if (n < 256)
    {
      *p++ = 0x81;
      *p++ = n;
    }
  else if (n < 65536)
    {
      *p++ = 0x82;
      *p++ = n >> 8;
      *p++ = n;
    }

  return p;
}


/* Create the final PKCS-12 object from the sequences contained in
   SEQLIST.  PW is the password. That array is terminated with an NULL
   object. */
static unsigned char *
create_final (struct buffer_s *sequences, const char *pw, size_t *r_length)
{
  int i;
  size_t needed = 0;
  size_t len[8], n;
  unsigned char *macstart;
  size_t maclen;
  unsigned char *result, *p;
  size_t resultlen;
  char salt[8];
  unsigned char keybuf[20];
  gcry_md_hd_t md;
  int rc;
  int with_mac = 1;


  /* 9 steps to create the pkcs#12 Krampf. */

  /* 8. The MAC. */
  /* We add this at step 0. */

  /* 7. All the buffers. */
  for (i=0; sequences[i].buffer; i++)
    needed += sequences[i].length;

  /* 6. This goes into a sequences. */
  len[6] = needed;
  n = compute_tag_length (needed);
  needed += n;

  /* 5. Encapsulate all in an octet string. */
  len[5] = needed;
  n = compute_tag_length (needed);
  needed += n;

  /* 4. And tag it with [0]. */
  len[4] = needed;
  n = compute_tag_length (needed);
  needed += n;

  /* 3. Prepend an data OID. */
  needed += 2 + DIM (oid_data);

  /* 2. Put all into a sequences. */
  len[2] = needed;
  n = compute_tag_length (needed);
  needed += n;

  /* 1. Prepend the version integer 3. */
  needed += 3;

  /* 0. And the final outer sequence. */
  if (with_mac)
    needed += DIM (data_mactemplate);
  len[0] = needed;
  n = compute_tag_length (needed);
  needed += n;

  /* Allocate a buffer. */
  result = gcry_malloc (needed);
  if (!result)
    {
      log_error ("error allocating buffer\n");
      return NULL;
    }
  p = result;

  /* 0. Store the very outer sequence. */
  p = store_tag_length (p, TAG_SEQUENCE, len[0]);

  /* 1. Store the version integer 3. */
  *p++ = TAG_INTEGER;
  *p++ = 1;
  *p++ = 3;

  /* 2. Store another sequence. */
  p = store_tag_length (p, TAG_SEQUENCE, len[2]);

  /* 3. Store the data OID. */
  p = store_tag_length (p, TAG_OBJECT_ID, DIM (oid_data));
  memcpy (p, oid_data, DIM (oid_data));
  p += DIM (oid_data);

  /* 4. Next comes a context tag. */
  p = store_tag_length (p, 0xa0, len[4]);

  /* 5. And an octet string. */
  p = store_tag_length (p, TAG_OCTET_STRING, len[5]);

  /* 6. And the inner sequence. */
  macstart = p;
  p = store_tag_length (p, TAG_SEQUENCE, len[6]);

  /* 7. Append all the buffers. */
  for (i=0; sequences[i].buffer; i++)
    {
      memcpy (p, sequences[i].buffer, sequences[i].length);
      p += sequences[i].length;
    }

  if (with_mac)
    {
      /* Intermezzo to compute the MAC. */
      maclen = p - macstart;
      gcry_randomize (salt, 8, GCRY_STRONG_RANDOM);
      if (string_to_key (3, salt, 8, 2048, pw, 20, keybuf))
        {
          gcry_free (result);
          return NULL;
        }
      rc = gcry_md_open (&md, GCRY_MD_SHA1, GCRY_MD_FLAG_HMAC);
      if (rc)
        {
          log_error ("gcry_md_open failed: %s\n", gpg_strerror (rc));
          gcry_free (result);
          return NULL;
        }
      rc = gcry_md_setkey (md, keybuf, 20);
      if (rc)
        {
          log_error ("gcry_md_setkey failed: %s\n", gpg_strerror (rc));
          gcry_md_close (md);
          gcry_free (result);
          return NULL;
        }
      gcry_md_write (md, macstart, maclen);

      /* 8. Append the MAC template and fix it up. */
      memcpy (p, data_mactemplate, DIM (data_mactemplate));
      memcpy (p + DATA_MACTEMPLATE_SALT_OFF, salt, 8);
      memcpy (p + DATA_MACTEMPLATE_MAC_OFF, gcry_md_read (md, 0), 20);
      p += DIM (data_mactemplate);
      gcry_md_close (md);
    }

  /* Ready. */
  resultlen = p - result;
  if (needed != resultlen)
    log_debug ("p12_parse: warning: length mismatch: %lu, %lu\n",
               (unsigned long)needed, (unsigned long)resultlen);

  *r_length = resultlen;
  return result;
}


/* Build a DER encoded SEQUENCE with the key:
 *
 * SEQUENCE {  -- OneAsymmetricKey (RFC-5958)
 *   INTEGER 0
 *   SEQUENCE {
 *     OBJECT IDENTIFIER rsaEncryption (1 2 840 113549 1 1 1)
 *     NULL
 *     }
 *   OCTET STRING, encapsulates {
 *     SEQUENCE {   -- RSAPrivateKey (RFC-3447)
 *       INTEGER 0  -- Version
 *       INTEGER    -- n
 *       INTEGER    -- e
 *       INTEGER    -- d
 *       INTEGER    -- p
 *       INTEGER    -- q
 *       INTEGER    -- d mod (p-1)
 *       INTEGER    -- d mod (q-1)
 *       INTEGER    -- q^-1 mod p
 *       }
 *     }
 *   }
 *
 * MODE controls what is being generated:
 *   0 - As described above
 *   1 - Ditto but without the padding
 *   2 - Only the inner part (pkcs#1)
 */

static unsigned char *
build_rsa_key_sequence (gcry_mpi_t *kparms, int mode, int padding,
                        size_t *r_length)
{
  int rc, i;
  size_t needed, n;
  unsigned char *plain, *p;
  size_t plainlen;
  size_t outseqlen, oidseqlen, octstrlen, inseqlen;

  needed = 3; /* The version integer with value 0. */
  for (i=0; kparms[i]; i++)
    {
      n = 0;
      rc = gcry_mpi_print (GCRYMPI_FMT_STD, NULL, 0, &n, kparms[i]);
      if (rc)
        {
          log_error ("error formatting parameter: %s\n", gpg_strerror (rc));
          return NULL;
        }
      needed += n;
      n = compute_tag_length (n);
      if (!n)
        return NULL;
      needed += n;
    }
  if (i != 8)
    {
      log_error ("invalid parameters for p12_build\n");
      return NULL;
    }
  /* Now this all goes into a sequence. */
  inseqlen = needed;
  n = compute_tag_length (needed);
  if (!n)
    return NULL;
  needed += n;

  if (mode != 2)
    {
      /* Encapsulate all into an octet string. */
      octstrlen = needed;
      n = compute_tag_length (needed);
      if (!n)
        return NULL;
      needed += n;
      /* Prepend the object identifier sequence. */
      oidseqlen = 2 + DIM (oid_rsaEncryption) + 2;
      needed += 2 + oidseqlen;
      /* The version number. */
      needed += 3;
      /* And finally put the whole thing into a sequence. */
      outseqlen = needed;
      n = compute_tag_length (needed);
      if (!n)
        return NULL;
      needed += n;
    }

  /* allocate 8 or 16 extra bytes for padding */
  plain = gcry_malloc_secure (needed+padding);
  if (!plain)
    {
      log_error ("error allocating encryption buffer\n");
      return NULL;
    }

  /* And now fill the plaintext buffer. */
  p = plain;
  if (mode != 2)
    {
      p = store_tag_length (p, TAG_SEQUENCE, outseqlen);
      /* Store version. */
      *p++ = TAG_INTEGER;
      *p++ = 1;
      *p++ = 0;
      /* Store object identifier sequence. */
      p = store_tag_length (p, TAG_SEQUENCE, oidseqlen);
      p = store_tag_length (p, TAG_OBJECT_ID, DIM (oid_rsaEncryption));
      memcpy (p, oid_rsaEncryption, DIM (oid_rsaEncryption));
      p += DIM (oid_rsaEncryption);
      *p++ = TAG_NULL;
      *p++ = 0;
      /* Start with the octet string. */
      p = store_tag_length (p, TAG_OCTET_STRING, octstrlen);
    }

  p = store_tag_length (p, TAG_SEQUENCE, inseqlen);
  /* Store the key parameters. */
  *p++ = TAG_INTEGER;
  *p++ = 1;
  *p++ = 0;
  for (i=0; kparms[i]; i++)
    {
      n = 0;
      rc = gcry_mpi_print (GCRYMPI_FMT_STD, NULL, 0, &n, kparms[i]);
      if (rc)
        {
          log_error ("oops: error formatting parameter: %s\n",
                     gpg_strerror (rc));
          gcry_free (plain);
          return NULL;
        }
      p = store_tag_length (p, TAG_INTEGER, n);

      n = plain + needed - p;
      rc = gcry_mpi_print (GCRYMPI_FMT_STD, p, n, &n, kparms[i]);
      if (rc)
        {
          log_error ("oops: error storing parameter: %s\n",
                     gpg_strerror (rc));
          gcry_free (plain);
          return NULL;
        }
      p += n;
    }

  plainlen = p - plain;
  log_assert (needed == plainlen);

  if (!mode)
    {
      /* Append some pad characters; we already allocated extra space. */
      n = padding - plainlen % padding;
      for (i=0; i < n; i++, plainlen++)
        *p++ = n;
    }

  *r_length = plainlen;
  return plain;
}


/* Build a DER encoded SEQUENCE for an ECC key:
 *
 * SEQUENCE {  -- OneAsymmetricKey (RFC-5958)
 *   INTEGER 0
 *   SEQUENCE {
 *     OBJECT IDENTIFIER ecPublicKey (1 2 840 10045 2 1)
 *     OBJECT IDENTIFIER -- curvename
 *     }
 *   OCTET STRING, encapsulates {
 *     SEQUENCE {      -- ECPrivateKey
 *       INTEGER  1    --  version
 *       OCTET STRING  -- privateKey
 *       [1] {
 *          BIT STRING - publicKey
 *       }
 *     }
 *   }
 * }
 *
 * For details see RFC-5480 and RFC-5915 (ECparameters are not created).
 *
 * KPARMS[0] := Opaque MPI with the curve name as dotted-decimal string.
 * KPARMS[1] := Opaque MPI with the public key (q)
 * KPARMS[2] := Opaque MPI with the private key (d)
 * MODE controls what is being generated:
 *    0 - As described above
 *    1 - Ditto but without the extra padding needed for pcsk#12
 *    2 - Only the octet string (ECPrivateKey)
 */

static unsigned char *
build_ecc_key_sequence (gcry_mpi_t *kparms, int mode, int padding,
                        size_t *r_length)
{
  gpg_error_t err;
  unsigned int nbits, n;
  const unsigned char *s;
  char *p;
  tlv_builder_t tb;
  void *result;
  size_t resultlen;
  const char *curve;
  unsigned int curvebits;
  int e;
  int i;
  int strip_one;

  for (i=0; kparms[i]; i++)
    ;
  if (i != 3)
    {
      log_error ("%s: invalid number of parameters\n", __func__);
      return NULL;
    }

  s = gcry_mpi_get_opaque (kparms[0], &nbits);
  n = (nbits+7)/8;
  p = xtrymalloc (n + 1);
  if (!p)
    {
      err = gpg_error_from_syserror ();
      log_error ("%s:%d: error getting parameter: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }
  memcpy (p, s, n);
  p[n] = 0;
  /* We need to use our OpenPGP mapping to turn a curve name into its
   * canonical numerical OID.  We should have a Libgcrypt function to
   * do this; see bug report #4926.  */
  curve = openpgp_curve_to_oid (p, &curvebits, NULL, 1);
  xfree (p);
  if (!curve)
    {
      err = gpg_error (GPG_ERR_UNKNOWN_CURVE);
      log_error ("%s:%d: error getting parameter: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }

  /* Unfortunately the private key D may come with a single leading
   * zero byte.  This is because at some point it was treated as
   * signed MPI and the code made sure that it is always interpreted
   * as unsigned.  Fortunately we got the size of the curve and can
   * detect such a case reliable.  */
  s = gcry_mpi_get_opaque (kparms[2], &nbits);
  n = (nbits+7)/8;
  strip_one = (n == (curvebits+7)/8 + 1 && !*s);


  tb = tlv_builder_new (1);
  if (!tb)
    {
      err = gpg_error_from_syserror ();
      log_error ("%s:%d: error creating new TLV builder: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }
  e = 0;
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  tlv_builder_add_ptr (tb, 0, TAG_INTEGER, "\0", 1);
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  e|= builder_add_oid (tb, 0, "1.2.840.10045.2.1");
  e|= builder_add_oid (tb, 0, curve);
  tlv_builder_add_end (tb);
  tlv_builder_add_tag (tb, 0, TAG_OCTET_STRING);
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  tlv_builder_add_ptr (tb, 0, TAG_INTEGER, "\x01", 1);
  e|= builder_add_mpi (tb, 0, TAG_OCTET_STRING, kparms[2], strip_one);
  tlv_builder_add_tag (tb, CLASS_CONTEXT, 1);
  e|= builder_add_mpi (tb, 0, TAG_BIT_STRING, kparms[1], 0);
  tlv_builder_add_end (tb);
  tlv_builder_add_end (tb);
  tlv_builder_add_end (tb);
  tlv_builder_add_end (tb);

  err = tlv_builder_finalize (tb, &result, &resultlen);
  if (err || e)
    {
      if (!err)
        err = gpg_error (GPG_ERR_GENERAL);
      log_error ("%s:%d: tlv building failed: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }

  /* Append some pad characters if needed. */
  if (!mode && (n = padding - resultlen % padding))
    {
      p = xtrymalloc_secure (resultlen + n);
      if (!p)
        {
          err = gpg_error_from_syserror ();
          log_error ("%s:%d: error allocating buffer: %s\n",
                     __func__, __LINE__, gpg_strerror (err));
          xfree (result);
          return NULL;
        }
      memcpy (p, result, resultlen);
      xfree (result);
      result = p;
      p = (unsigned char*)result + resultlen;
      for (i=0; i < n; i++, resultlen++)
        *p++ = n;
    }

  *r_length = resultlen;

  return result;
}


/* Build a DER encoded SEQUENCE for a composite ML-KEM key:
 *
 * SEQUENCE {  -- OneAsymmetricKey (RFC-5958)
 *   INTEGER 0
 *   SEQUENCE {
 *     OBJECT IDENTIFIER (1 3 6 1 5 5 7 6 59) -- or 60, 61 ...
 *     }
 *   OCTET STRING --  mlkem_seed || ecc_d
 * }
 *
 * KPARMS[0] := Opaque MPI with the Algo OID as dotted-decimal string.
 * KPARMS[1] := Opaque MPI with the private ML-KEM seed (seed)
 * KPARMS[2] := Opaque MPI with the private ECC key (d)
 * MODE controls what is being generated:
 *    0 - As described above
 *    1 - Ditto but without the extra padding needed for pkcs#12
 *    2 - Only the octet string (ECPrivateKey)
 */
static unsigned char *
build_mlkem_key_sequence (gcry_mpi_t *kparms, int mode, int padding,
                          size_t *r_length)
{
  gpg_error_t err;
  unsigned int nbits, n;
  const unsigned char *s;
  char *algooid = NULL;
  const unsigned char *mlkem_seed, *ecc_d;
  size_t mlkem_seedlen, ecc_dlen;
  tlv_builder_t tb;
  unsigned char *key = NULL;
  size_t keylen;
  void *result = NULL;
  size_t resultlen;
  int e;
  int i;


  for (i=0; kparms[i]; i++)
    ;
  if (i != 3)
    {
      log_error ("%s: invalid number of parameters\n", __func__);
      goto leave;
    }

  s = gcry_mpi_get_opaque (kparms[0], &nbits);
  n = (nbits+7)/8;
  algooid = xtrymalloc (n + 1);
  if (!algooid)
    {
      err = gpg_error_from_syserror ();
      log_error ("%s:%d: error getting parameter: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      goto leave;
    }
  memcpy (algooid, s, n);
  algooid[n] = 0;

  mlkem_seed = gcry_mpi_get_opaque (kparms[1], &nbits);
  mlkem_seedlen = (nbits+7)/8;

  ecc_d = gcry_mpi_get_opaque (kparms[2], &nbits);
  ecc_dlen = (nbits+7)/8;

  if (mlkem_seedlen != 64 || ecc_dlen < 32)
    {
      log_error ("%s:%d: invalid parameterlen (mlkem=%zu,ecc=%zu)\n",
                 __func__, __LINE__, mlkem_seedlen, ecc_dlen);
      goto leave;
    }

  keylen = mlkem_seedlen + ecc_dlen;
  key = xtrymalloc_secure (keylen);
  if (!key)
    {
      err = gpg_error_from_syserror ();
      log_error ("%s:%d: error allocating temp memory for key: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      goto leave;
    }
  memcpy (key, mlkem_seed, mlkem_seedlen);
  memcpy (key+mlkem_seedlen, ecc_d, ecc_dlen);

  tb = tlv_builder_new (1 /*(use secmem)*/);
  if (!tb)
    {
      err = gpg_error_from_syserror ();
      log_error ("%s:%d: error creating new TLV builder: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      goto leave;
    }
  e = 0;
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  tlv_builder_add_ptr (tb, 0, TAG_INTEGER, "\0", 1);
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  e|= builder_add_oid (tb, 0, algooid);
  tlv_builder_add_end (tb);
  tlv_builder_add_ptr (tb, 0, TAG_OCTET_STRING, key, keylen);
  tlv_builder_add_end (tb);

  err = tlv_builder_finalize (tb, &result, &resultlen);
  if (err || e)
    {
      if (!err)
        err = gpg_error (GPG_ERR_GENERAL);
      log_error ("%s:%d: tlv building failed: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      xfree (result); result = NULL;
      goto leave;
    }

  /* Append some pad characters if needed. */
  if (!mode && (n = padding - resultlen % padding))
    {
      unsigned char *p = xtrymalloc_secure (resultlen + n);
      if (!p)
        {
          err = gpg_error_from_syserror ();
          log_error ("%s:%d: error allocating buffer: %s\n",
                     __func__, __LINE__, gpg_strerror (err));
          xfree (result);
          return NULL;
        }
      memcpy (p, result, resultlen);
      xfree (result);
      result = p;
      p = (unsigned char*)result + resultlen;
      for (i=0; i < n; i++, resultlen++)
        *p++ = n;
    }

  *r_length = resultlen;

 leave:
  if (key)
    {
      wipememory (key, keylen);
      xfree (key);
    }
  xfree (algooid);
  return result;
}


/* Some common DER building code.  The function returns true on error.  */
static int
build_algo_and_salt (tlv_builder_t tb, const void *salt, size_t saltlen,
                     const void *iv, size_t ivlen, unsigned int itercount,
                     int use_40bitrc2)
{
  int e = 0;
  int use_pbes2 = iv && ivlen;

  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#8)*/
  if (use_pbes2)
    {
      e|= builder_add_oid (tb, 0, "1.2.840.113549.1.5.13"); /*pkcs5PBES2*/
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#9)*/
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#10)*/
      e|= builder_add_oid (tb, 0, "1.2.840.113549.1.5.12"); /*pkcs5PBKDF2*/
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#11)*/
      tlv_builder_add_val (tb, 0, TAG_OCTET_STRING, salt, saltlen);
      builder_add_int (tb, itercount);
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#12)*/
      e|= builder_add_oid (tb, 0, "1.2.840.113549.2.9"); /*hmacWithSHA256*/
      tlv_builder_add_ptr (tb, 0, TAG_NULL, NULL, 0);
      tlv_builder_add_end (tb); /*(cnt#12)*/
      tlv_builder_add_end (tb); /*(cnt#11)*/
      tlv_builder_add_end (tb); /*(cnt#10)*/
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#9.1)*/
      e|= builder_add_oid (tb, 0, "2.16.840.1.101.3.4.1.42"); /*aes256-CBC*/
      tlv_builder_add_val (tb, 0, TAG_OCTET_STRING, iv, ivlen);
      tlv_builder_add_end (tb); /*(cnt#9.1)*/
      tlv_builder_add_end (tb); /*(cnt#9)*/
    }
  else
    {
      if (use_40bitrc2)
        e|= builder_add_oid (tb, 0, "1.2.840.113549.1.12.1.6"); /*40bitrc2*/
      else
        e|= builder_add_oid (tb, 0, "1.2.840.113549.1.12.1.3"); /*3des-CBC*/
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#9)*/
      tlv_builder_add_val (tb, 0, TAG_OCTET_STRING, salt, saltlen);
      builder_add_int (tb, itercount);
      tlv_builder_add_end (tb); /*(cnt#9)*/
    }
  tlv_builder_add_end (tb); /*(cnt#8)*/
  return e;
}


/* (BUFFER,BUFLEN) has the encrypted key.  SALT has the 8 bytes of the
 * salt.  SHA1HASH is the identifier for the certificate.  KEYIDSTR is
 * a string with the 8 character key identifier.  R_LENGTH received
 * the length of the reated DER block.  The return value is the
 * allocated DER block.  If IV and IVLEN are set PBES2 key wrapping is
 * used with AES256-CBC abd hmacSHA256.  */
static unsigned char *
build_key_bag (unsigned char *buffer, size_t buflen, char *salt,
               const void *iv, size_t ivlen, unsigned int itercount,
               const unsigned char *sha1hash, const char *keyidstr,
               size_t *r_length)
{
  gpg_error_t err;
  int e;
  tlv_builder_t tb;
  void *keybag;
  size_t keybaglen;

  tb = tlv_builder_new (1);
  if (!tb)
    {
      err = gpg_error_from_syserror ();
      log_error ("%s:%d: error creating new TLV builder: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }
  e = 0;

  /* 0. Store the first sequence. */
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /* (cnt#1) */
  e|= builder_add_oid (tb, 0, "1.2.840.113549.1.7.1"); /* data */
  tlv_builder_add_tag (tb, CLASS_CONTEXT, 0); /* [0] tag  (cnt#2) */
  tlv_builder_add_tag (tb, 0, TAG_OCTET_STRING); /*(cnt#3)*/
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#4)*/
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#5)*/
  e|= builder_add_oid (tb, 0, "1.2.840.113549.1.12.10.1.2"); /*shroudedKeyBag*/
  tlv_builder_add_tag (tb, CLASS_CONTEXT, 0); /* [0] tag (cnt#6)*/
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE); /*(cnt#7)*/
  e|= build_algo_and_salt (tb, salt, 8, iv, ivlen, itercount, 0);
  tlv_builder_add_ptr (tb, 0, TAG_OCTET_STRING, buffer, buflen);
  tlv_builder_add_end (tb); /*(cnt#7)*/
  tlv_builder_add_end (tb); /*(cnt#6)*/

  /* Append the attributes. */
  if (sha1hash)
    {
      char *friendlyname;

      tlv_builder_add_tag (tb, 0, TAG_SET);
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
      e|= builder_add_oid (tb, 0, "1.2.840.113549.1.9.20"); /*friendlyName*/
      tlv_builder_add_tag (tb, 0, TAG_SET);
      friendlyname = strconcat ("GnuPG exported certificate ", keyidstr, NULL);
      if (!friendlyname)
        {
          log_error ("%s: malloc failed\n", __func__);
          e |= 1;
        }
      else
        {
          e|= builder_add_bmp_string (tb, friendlyname);
          xfree (friendlyname);
        }
      tlv_builder_add_end (tb);  /*Set*/
      tlv_builder_add_end (tb);  /*Sequence*/
      tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
      e|= builder_add_oid (tb, 0, "1.2.840.113549.1.9.21"); /*localKeyId*/
      tlv_builder_add_tag (tb, 0, TAG_SET);
      tlv_builder_add_val (tb, 0, TAG_OCTET_STRING, sha1hash, 20);
      tlv_builder_add_end (tb);  /*Set*/
      tlv_builder_add_end (tb);  /*Sequence*/
      tlv_builder_add_end (tb);  /*Set*/
    }
  /* Close everything.  */
  tlv_builder_add_end (tb);  /*Sequence (cnt#5)*/
  tlv_builder_add_end (tb);  /*Sequence (cnt#4)*/
  tlv_builder_add_end (tb);  /*constructed OCTET STRING (cnt#3)*/
  tlv_builder_add_end (tb);  /*[0] (cnt#2)*/
  tlv_builder_add_end (tb);  /*Sequence (cnt#1)*/

  /* Get the DER.  */
  err = tlv_builder_finalize (tb, &keybag, &keybaglen);
  if (err || e)
    {
      if (!err)
        err = gpg_error (GPG_ERR_GENERAL);
      log_error ("%s:%d: tlv building failed: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }
  *r_length = keybaglen;
  return keybag;
}


/* Somewhat similar to build_key_bag but used for the cert bag.  */
static unsigned char *
build_cert_bag (unsigned char *buffer, size_t buflen, char *salt,
                const void *iv, size_t ivlen, unsigned int itercount,
                size_t *r_length)
{
  gpg_error_t err;
  int e;
  tlv_builder_t tb;
  void *certbag;
  size_t certbaglen;

  tb = tlv_builder_new (0);  /* No secure memory required.  The
                              * encryption of the certificate is more
                              * or less a joke.  */
  if (!tb)
    {
      err = gpg_error_from_syserror ();
      log_error ("%s:%d: error creating new TLV builder: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }
  e = 0;

  /* 0. Store the first sequence. */
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  e|= builder_add_oid (tb, 0, "1.2.840.113549.1.7.6"); /*encryptedData*/
  tlv_builder_add_tag (tb, CLASS_CONTEXT, 0);          /* [0] tag */
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  builder_add_int (tb, 0);                             /* version */
  tlv_builder_add_tag (tb, 0, TAG_SEQUENCE);
  e|= builder_add_oid (tb, 0, "1.2.840.113549.1.7.1"); /* data */
  e|= build_algo_and_salt (tb, salt, 8, iv, ivlen, itercount, 1);
  tlv_builder_add_ptr (tb, CLASS_CONTEXT, 0, buffer, buflen);
  tlv_builder_add_end (tb);
  tlv_builder_add_end (tb);
  tlv_builder_add_end (tb);  /*[0]*/
  tlv_builder_add_end (tb);  /*Sequence*/

  /* Get the DER.  */
  err = tlv_builder_finalize (tb, &certbag, &certbaglen);
  if (err || e)
    {
      if (!err)
        err = gpg_error (GPG_ERR_GENERAL);
      log_error ("%s:%d: tlv building failed: %s\n",
                 __func__, __LINE__, gpg_strerror (err));
      return NULL;
    }
  *r_length = certbaglen;
  return certbag;
}


static unsigned char *
build_cert_sequence (const unsigned char *buffer, size_t buflen, int padding,
                     const unsigned char *sha1hash, const char *keyidstr,
                     size_t *r_length)
{
  size_t len[8], needed, n;
  unsigned char *p, *certseq;
  size_t certseqlen;
  int i;

  log_assert (strlen (keyidstr) == 8);
  log_assert (padding == 8 || padding == 16);

  /* Walk 8 steps down to collect the info: */

  /* 7. The data goes into an octet string. */
  needed = compute_tag_length (buflen);
  needed += buflen;

  /* 6. A [0] tag. */
  len[6] = needed;
  needed += compute_tag_length (needed);

  /* 5. An OID. */
  needed += 2 + DIM (oid_x509Certificate_for_pkcs_12);

  /* 4. A sequence. */
  len[4] = needed;
  needed += compute_tag_length (needed);

  /* 3. A [0] tag. */
  len[3] = needed;
  needed += compute_tag_length (needed);

  /* 2b. The attributes which are appended at the end. */
  if (sha1hash)
    needed += DIM (data_attrtemplate) + 20;

  /* 2. An OID. */
  needed += 2 + DIM (oid_pkcs_12_CertBag);

  /* 1. A sequence. */
  len[1] = needed;
  needed += compute_tag_length (needed);

  /* 0. The first sequence. */
  len[0] = needed;
  needed += compute_tag_length (needed);

  /* Now that we have all length information, allocate a buffer. */
  p = certseq = gcry_malloc (needed + padding);
  if (!certseq)
    {
      log_error ("error allocating buffer\n");
      return NULL;
    }

  /* Walk 8 steps up to store the data. */

  /* 0. Store the first sequence. */
  p = store_tag_length (p, TAG_SEQUENCE, len[0]);

  /* 1. Store the second sequence. */
  p = store_tag_length (p, TAG_SEQUENCE, len[1]);

  /* 2. Store the pkcs12-cert-bag OID. */
  p = store_tag_length (p, TAG_OBJECT_ID, DIM (oid_pkcs_12_CertBag));
  memcpy (p, oid_pkcs_12_CertBag, DIM (oid_pkcs_12_CertBag));
  p += DIM (oid_pkcs_12_CertBag);

  /* 3. Store a [0] tag. */
  p = store_tag_length (p, 0xa0, len[3]);

  /* 4. Store a sequence. */
  p = store_tag_length (p, TAG_SEQUENCE, len[4]);

  /* 5. Store the x509Certificate OID. */
  p = store_tag_length (p, TAG_OBJECT_ID,
                        DIM (oid_x509Certificate_for_pkcs_12));
  memcpy (p, oid_x509Certificate_for_pkcs_12,
          DIM (oid_x509Certificate_for_pkcs_12));
  p += DIM (oid_x509Certificate_for_pkcs_12);

  /* 6. Store a [0] tag. */
  p = store_tag_length (p, 0xa0, len[6]);

  /* 7. And the octet string with the actual certificate. */
  p = store_tag_length (p, TAG_OCTET_STRING, buflen);
  memcpy (p, buffer, buflen);
  p += buflen;

  /* Append the attributes whose length we calculated at step 2b. */
  if (sha1hash)
    {
      memcpy (p, data_attrtemplate, DIM (data_attrtemplate));
      for (i=0; i < 8; i++)
        p[DATA_ATTRTEMPLATE_KEYID_OFF+2*i+1] = keyidstr[i];
      p += DIM (data_attrtemplate);
      memcpy (p, sha1hash, 20);
      p += 20;
    }

  certseqlen = p - certseq;
  if (needed != certseqlen)
    log_debug ("p12_parse: warning: length mismatch: %lu, %lu\n",
               (unsigned long)needed, (unsigned long)certseqlen);

  /* Append some pad characters; we already allocated extra space. */
  n = padding - certseqlen % padding;
  for (i=0; i < n; i++, certseqlen++)
    *p++ = n;

  *r_length = certseqlen;
  return certseq;
}


/* Expect the RSA key parameters in KPARMS and a password in PW.
   Create a PKCS structure from it and return it as well as the length
   in R_LENGTH; return NULL in case of an error.  If CHARSET is not
   NULL, re-encode PW to that character set.  With MODERN set AES256
   is used inastead of the legacy algorithms. */
unsigned char *
p12_build (gcry_mpi_t *kparms, int keytype,
           const void *cert, size_t certlen,
           const char *pw, const char *charset, int modern, size_t *r_length)
{
  unsigned char *buffer = NULL;
  size_t n, buflen;
  char salt[8];
  struct buffer_s seqlist[3];
  int seqlistidx = 0;
  unsigned char sha1hash[20];
  char keyidstr[8+1];
  char *pwbuf = NULL;
  size_t pwbufsize = 0;

  n = buflen = 0; /* (avoid compiler warning). */
  memset (sha1hash, 0, 20);
  *keyidstr = 0;

  if (charset && pw && *pw)
    {
      jnlib_iconv_t cd;
      const char *inptr;
      char *outptr;
      size_t inbytes, outbytes;

      /* We assume that the converted passphrase is at max 2 times
         longer than its utf-8 encoding. */
      pwbufsize = strlen (pw)*2 + 1;
      pwbuf = gcry_malloc_secure (pwbufsize);
      if (!pwbuf)
        {
          log_error ("out of secure memory while converting passphrase\n");
          goto failure;
        }

      cd = jnlib_iconv_open (charset, "utf-8");
      if (cd == (jnlib_iconv_t)(-1))
        {
          log_error ("can't convert passphrase to"
                     " requested charset '%s': %s\n",
                     charset, strerror (errno));
          goto failure;
        }

      inptr = pw;
      inbytes = strlen (pw);
      outptr = pwbuf;
      outbytes = pwbufsize - 1;
      if ( jnlib_iconv (cd, (const char **)&inptr, &inbytes,
                      &outptr, &outbytes) == (size_t)-1)
        {
          log_error ("error converting passphrase to"
                     " requested charset '%s': %s\n",
                     charset, strerror (errno));
          jnlib_iconv_close (cd);
          goto failure;
        }
      *outptr = 0;
      jnlib_iconv_close (cd);
      pw = pwbuf;
    }


  if (cert && certlen)
    {
      int cipher_algo = GCRY_CIPHER_RFC2268_40;
      int hash_algo = GCRY_MD_SHA1;
      unsigned int itercount = 2048;
      unsigned char *iv = NULL;
      size_t ivlen = 0;
      int padlen;

      if (modern)
        {
          cipher_algo = GCRY_CIPHER_AES256;
          hash_algo = GCRY_MD_SHA256;
        }
      padlen = gcry_cipher_get_algo_blklen (cipher_algo);

      /* Calculate the hash value we need for the bag attributes. */
      gcry_md_hash_buffer (GCRY_MD_SHA1, sha1hash, cert, certlen);
      sprintf (keyidstr, "%02x%02x%02x%02x",
               sha1hash[16], sha1hash[17], sha1hash[18], sha1hash[19]);

      /* Encode the certificate. */
      buffer = build_cert_sequence (cert, certlen, padlen, sha1hash, keyidstr,
                                    &buflen);
      if (!buffer)
        goto failure;

      /* Encrypt it. */
      gcry_randomize (salt, 8, GCRY_STRONG_RANDOM);
      if (modern)
        {
          ivlen = padlen;
          iv = xtrymalloc (padlen);
          if (!iv)
            {
              log_error ("%s: malloc failed\n", __func__);
              goto failure;
            }
          gcry_randomize (iv, ivlen, GCRY_STRONG_RANDOM);
        }
      crypt_block (buffer, buflen, salt, 8, 2048, iv, ivlen, pw,
                   cipher_algo, hash_algo, 1);

      /* Encode the encrypted stuff into a bag. */
      seqlist[seqlistidx].buffer = build_cert_bag (buffer, buflen, salt,
                                                   iv, ivlen, itercount, &n);
      seqlist[seqlistidx].length = n;
      gcry_free (buffer);
      buffer = NULL;
      if (!seqlist[seqlistidx].buffer)
        goto failure;
      seqlistidx++;
    }


  if (kparms)
    {
      /* Encode the key. */
      int cipher_algo = GCRY_CIPHER_3DES;
      int hash_algo = GCRY_MD_SHA1;
      unsigned int itercount = 2048;
      unsigned char *iv = NULL;
      size_t ivlen = 0;
      int padlen;

      if (modern)
        {
          cipher_algo = GCRY_CIPHER_AES256;
          hash_algo = GCRY_MD_SHA256;
        }

      padlen = gcry_cipher_get_algo_blklen (cipher_algo);
      log_assert (padlen >= 8);
      if (keytype == GCRY_PK_MLKEM)  /* Composite */
        buffer = build_mlkem_key_sequence (kparms, 0, padlen, &buflen);
      else if (keytype == GCRY_PK_ECC)
        buffer = build_ecc_key_sequence (kparms, 0, padlen, &buflen);
      else
        buffer = build_rsa_key_sequence (kparms, 0, padlen, &buflen);
      if (!buffer)
        goto failure;

      /* Encrypt it. */
      gcry_randomize (salt, 8, GCRY_STRONG_RANDOM);
      if (modern)
        {
          ivlen = padlen;
          iv = xtrymalloc (padlen);
          if (!iv)
            {
              log_error ("%s: malloc failed\n", __func__);
              goto failure;
            }
          gcry_randomize (iv, ivlen, GCRY_STRONG_RANDOM);
        }
      crypt_block (buffer, buflen, salt, 8, 2048, iv, ivlen,
                   pw, cipher_algo, hash_algo, 1);

      /* Encode the encrypted stuff into a bag. */
      if (cert && certlen)
        seqlist[seqlistidx].buffer = build_key_bag (buffer, buflen, salt,
                                                    iv, ivlen, itercount,
                                                    sha1hash, keyidstr, &n);
      else
        seqlist[seqlistidx].buffer = build_key_bag (buffer, buflen, salt,
                                                    iv, ivlen, itercount,
                                                    NULL, NULL, &n);
      seqlist[seqlistidx].length = n;
      xfree (iv); iv = NULL;
      gcry_free (buffer);
      buffer = NULL;
      if (!seqlist[seqlistidx].buffer)
        goto failure;
      seqlistidx++;
    }

  seqlist[seqlistidx].buffer = NULL;
  seqlist[seqlistidx].length = 0;

  buffer = create_final (seqlist, pw, &buflen);

 failure:
  if (pwbuf)
    {
      /* Note that wipememory is not really needed due to the use of
         gcry_malloc_secure.  */
      wipememory (pwbuf, pwbufsize);
      gcry_free (pwbuf);
    }
  for ( ; seqlistidx; seqlistidx--)
    gcry_free (seqlist[seqlistidx].buffer);

  *r_length = buffer? buflen : 0;
  return buffer;
}


/* This is actually not a PKCS#12 function but one which creates an
 * unencrypted PKCS#1 private key.  KEYTYPE is one of the GCRY_PK_
 * values.  */
unsigned char *
p12_raw_build (gcry_mpi_t *kparms, int keytype, int rawmode, size_t *r_length)
{
  unsigned char *buffer;
  size_t buflen;

  log_assert (rawmode == 1 || rawmode == 2);

  /* Note that the padding is not actually used.  */
  if (keytype == GCRY_PK_MLKEM)  /* Composite */
    buffer = build_mlkem_key_sequence (kparms, rawmode, 16, &buflen);
  else if (keytype == GCRY_PK_ECC)
    buffer = build_ecc_key_sequence (kparms, rawmode, 16, &buflen);
  else if (keytype == GCRY_PK_RSA)
    buffer = build_rsa_key_sequence (kparms, rawmode, 16, &buflen);
  else
    {
      log_error ("%s: invalid keytype %d\n", __func__, keytype);
      buffer = NULL;
    }
  if (!buffer)
    return NULL;

  *r_length = buflen;
  return buffer;
}
