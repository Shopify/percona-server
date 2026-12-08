/*
  Copyright (c) 2026, Shopify Inc.

  This program is free software; you can redistribute it and/or modify
  it under the terms of the GNU General Public License, version 2.0,
  as published by the Free Software Foundation.

  This program is designed to work with certain software (including
  but not limited to OpenSSL) that is licensed under separate terms,
  as designated in a particular file or component or in included license
  documentation.  The authors of MySQL hereby grant you an additional
  permission to link the program and your derivative works with the
  separately licensed software that they have either included with
  the program or referenced in the documentation.

  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program; if not, write to the Free Software
  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
*/

#include <gtest/gtest.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#include <memory>

#include "dh_ecdh_config.h"

namespace {

class TlsGroupsTest : public testing::Test {
 protected:
  void CheckHandshake(int version, const char *groups, const char *expected,
                      const char *required_group = nullptr) {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> server_ctx(
        SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> client_ctx(
        SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    ASSERT_NE(server_ctx, nullptr);
    ASSERT_NE(client_ctx, nullptr);
    ASSERT_EQ(SSL_CTX_set_min_proto_version(client_ctx.get(), version), 1);
    ASSERT_EQ(SSL_CTX_set_max_proto_version(client_ctx.get(), version), 1);
    if (required_group != nullptr) {
      auto free_names = [](STACK_OF(OPENSSL_CSTRING) *names) {
        sk_OPENSSL_CSTRING_free(names);
      };
      std::unique_ptr<STACK_OF(OPENSSL_CSTRING), decltype(free_names)> names(
          sk_OPENSSL_CSTRING_new_null(), free_names);
      ASSERT_NE(names, nullptr);
      ASSERT_EQ(SSL_CTX_get0_implemented_groups(client_ctx.get(), 1, names.get()),
                1);
      bool supported = false;
      for (int i = 0; i < sk_OPENSSL_CSTRING_num(names.get()); ++i) {
        if (OPENSSL_strcasecmp(sk_OPENSSL_CSTRING_value(names.get(), i),
                               required_group) == 0) {
          supported = true;
          break;
        }
      }
      if (!supported) {
        GTEST_SKIP() << required_group << " is unavailable";
      }
    }
    ASSERT_FALSE(set_dh(server_ctx.get()));
    ASSERT_FALSE(set_ecdh(server_ctx.get()));
    if (groups != nullptr) {
      ASSERT_EQ(
          SSL_CTX_set1_groups_list(client_ctx.get(), const_cast<char *>(groups)),
          1);
    }

    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    ASSERT_NE(key, nullptr);
    ASSERT_NE(cert, nullptr);
    ASSERT_NE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0), nullptr);
    ASSERT_NE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600), nullptr);
    ASSERT_EQ(X509_set_pubkey(cert.get(), key.get()), 1);
    ASSERT_GT(X509_sign(cert.get(), key.get(), EVP_sha256()), 0);
    ASSERT_EQ(SSL_CTX_use_certificate(server_ctx.get(), cert.get()), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey(server_ctx.get(), key.get()), 1);

    std::unique_ptr<SSL, decltype(&SSL_free)> server(SSL_new(server_ctx.get()),
                                                   SSL_free);
    std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(client_ctx.get()),
                                                   SSL_free);
    ASSERT_NE(server, nullptr);
    ASSERT_NE(client, nullptr);

    BIO *server_bio = nullptr;
    BIO *client_bio = nullptr;
    ASSERT_EQ(BIO_new_bio_pair(&server_bio, 0, &client_bio, 0), 1);
    SSL_set_bio(server.get(), server_bio, server_bio);
    SSL_set_bio(client.get(), client_bio, client_bio);
    SSL_set_accept_state(server.get());
    SSL_set_connect_state(client.get());

    for (int i = 0; i < 16; ++i) {
      for (SSL *peer : {client.get(), server.get()}) {
        if (SSL_is_init_finished(peer)) continue;
        const int result = SSL_do_handshake(peer);
        if (result == 1) continue;
        const int error = SSL_get_error(peer, result);
        ASSERT_TRUE(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
            << ERR_error_string(ERR_peek_last_error(), nullptr);
      }
      if (SSL_is_init_finished(client.get()) &&
          SSL_is_init_finished(server.get())) {
        break;
      }
    }

    ASSERT_TRUE(SSL_is_init_finished(client.get()));
    ASSERT_TRUE(SSL_is_init_finished(server.get()));
    EXPECT_STREQ(SSL_group_to_name(client.get(),
                                  SSL_get_negotiated_group(client.get())),
                 expected);
  }
};

TEST_F(TlsGroupsTest, DefaultTls13) {
  CheckHandshake(TLS1_3_VERSION, nullptr, "X25519MLKEM768", "X25519MLKEM768");
}

TEST_F(TlsGroupsTest, HybridOnlyTls13) {
  CheckHandshake(TLS1_3_VERSION, "X25519MLKEM768", "X25519MLKEM768",
                 "X25519MLKEM768");
}

TEST_F(TlsGroupsTest, MlKem512OnlyTls13) {
  CheckHandshake(TLS1_3_VERSION, "MLKEM512", "MLKEM512", "MLKEM512");
}

TEST_F(TlsGroupsTest, X25519OnlyTls13) {
  CheckHandshake(TLS1_3_VERSION, "X25519", "x25519", "X25519");
}

TEST_F(TlsGroupsTest, P256OnlyTls13) {
  CheckHandshake(TLS1_3_VERSION, "P-256", "secp256r1");
}

TEST_F(TlsGroupsTest, P256OnlyTls12) {
  CheckHandshake(TLS1_2_VERSION, "P-256", "secp256r1");
}

}  // namespace
