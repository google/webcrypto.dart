// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

import 'wrap_key_jwk.dart' as wrap_key_jwk;
import 'wrap_key_raw.dart' as wrap_key_raw;

void main() {
  group('doc/wrap-key.md', () {
    test('AES-GCM wrap raw HMAC key', () async {
      // #region aes_gcm_wrapping_key
      final wrappingKey = await AesGcmSecretKey.importRawKey(
        Uint8List.fromList(List<int>.generate(16, (i) => i + 1)),
      );
      // #endregion aes_gcm_wrapping_key

      // #region aes_gcm_hmac_key
      final hmacKey = await HmacSecretKey.importRawKey(
        Uint8List.fromList(List<int>.generate(32, (i) => 0x80 + i)),
        Hash.sha256,
      );
      // #endregion aes_gcm_hmac_key

      // #region aes_gcm_wrap_raw
      final iv = Uint8List.fromList(List<int>.generate(12, (i) => 0x20 + i));
      final additionalData = Uint8List.fromList(
        List<int>.generate(8, (i) => 0x40 + i),
      );

      final wrappedKey = await wrappingKey.encryptBytes(
        await hmacKey.exportRawKey(),
        iv,
        additionalData: additionalData,
      );
      // #endregion aes_gcm_wrap_raw

      // #region aes_gcm_unwrap_raw
      final unwrappedRaw = await wrappingKey.decryptBytes(
        wrappedKey,
        iv,
        additionalData: additionalData,
      );
      final unwrappedKey = await HmacSecretKey.importRawKey(
        unwrappedRaw,
        Hash.sha256,
      );
      // #endregion aes_gcm_unwrap_raw

      expect(
        await unwrappedKey.exportRawKey(),
        orderedEquals(await hmacKey.exportRawKey()),
      );
    });

    test('AES-GCM wrap raw validation', () async {
      await wrap_key_raw.main();
    });

    test('AES-GCM wrap SPKI and PKCS #8 keys', () async {
      // #region aes_gcm_wrap_spki
      final wrappingKey = await AesGcmSecretKey.generateKey(128);
      final rsaKeyPair = await RsaOaepPrivateKey.generateKey(
        2048,
        BigInt.from(65537),
        Hash.sha256,
      );

      final iv = Uint8List(12);
      fillRandomBytes(iv);

      final wrappedPublicKey = await wrappingKey.encryptBytes(
        await rsaKeyPair.publicKey.exportSpkiKey(),
        iv,
      );

      final unwrappedSpki = await wrappingKey.decryptBytes(
        wrappedPublicKey,
        iv,
      );
      final publicKey = await RsaOaepPublicKey.importSpkiKey(
        unwrappedSpki,
        Hash.sha256,
      );
      // #endregion aes_gcm_wrap_spki

      // #region aes_gcm_wrap_pkcs8
      final wrappedPrivateKey = await wrappingKey.encryptBytes(
        await rsaKeyPair.privateKey.exportPkcs8Key(),
        iv,
      );

      final unwrappedPkcs8 = await wrappingKey.decryptBytes(
        wrappedPrivateKey,
        iv,
      );
      final privateKey = await RsaOaepPrivateKey.importPkcs8Key(
        unwrappedPkcs8,
        Hash.sha256,
      );
      // #endregion aes_gcm_wrap_pkcs8

      expect(
        await publicKey.exportSpkiKey(),
        orderedEquals(await rsaKeyPair.publicKey.exportSpkiKey()),
      );
      expect(
        await privateKey.exportPkcs8Key(),
        orderedEquals(await rsaKeyPair.privateKey.exportPkcs8Key()),
      );
    });

    test('RSA-OAEP wrap raw HMAC key', () async {
      // #region rsa_oaep_wrap_raw
      final rsaKeyPair = await RsaOaepPrivateKey.generateKey(
        2048,
        BigInt.from(65537),
        Hash.sha256,
      );
      final hmacKey = await HmacSecretKey.generateKey(Hash.sha256);

      final wrappedKey = await rsaKeyPair.publicKey.encryptBytes(
        await hmacKey.exportRawKey(),
        label: const [1, 2, 3, 4],
      );

      final unwrappedRaw = await rsaKeyPair.privateKey.decryptBytes(
        wrappedKey,
        label: const [1, 2, 3, 4],
      );
      final unwrappedKey = await HmacSecretKey.importRawKey(
        unwrappedRaw,
        Hash.sha256,
      );
      // #endregion rsa_oaep_wrap_raw

      expect(
        await unwrappedKey.exportRawKey(),
        orderedEquals(await hmacKey.exportRawKey()),
      );
    });

    test('JWK manual wrap', () async {
      await wrap_key_jwk.main();
    });
  });
}
