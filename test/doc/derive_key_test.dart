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

import 'dart:convert';

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

import '../../example/example.dart' as readme_example;
import 'derive_key_ecdh.dart' as derive_key_ecdh;
import 'derive_key_hkdf.dart' as derive_key_hkdf;
import 'derive_key_pbkdf2.dart' as derive_key_pbkdf2;

void main() {
  test('README example', () async {
    await readme_example.main();
  });

  group('doc/derive-key.md', () {
    test('ECDH derive key', () async {
      // #region ecdh_generate
      final aliceKeyPair = await EcdhPrivateKey.generateKey(EllipticCurve.p256);
      final bobKeyPair = await EcdhPrivateKey.generateKey(EllipticCurve.p256);
      // #endregion ecdh_generate

      // #region ecdh_derive_bits
      final sharedSecretAlice = await aliceKeyPair.privateKey.deriveBits(
        256, // derive a 256-bit secret
        bobKeyPair.publicKey, // Bob's public key
      );

      // Bob independently derives the same 256-bit secret using Alice's public key:
      final sharedSecretBob = await bobKeyPair.privateKey.deriveBits(
        256, // derive a 256-bit secret
        aliceKeyPair.publicKey, // Alice's public key
      );
      assert(
        base64.encode(sharedSecretAlice) == base64.encode(sharedSecretBob),
      );
      // #endregion ecdh_derive_bits

      // #region ecdh_import_key
      final key = await AesGcmSecretKey.importRawKey(sharedSecretAlice);
      // #endregion ecdh_import_key

      expect(await key.exportRawKey(), orderedEquals(sharedSecretAlice));
    });

    test('ECDH validation', () async {
      await derive_key_ecdh.main();
    });

    test('HKDF derive key', () async {
      // #region hkdf_import_raw_key
      final masterKeyData = utf8.encode(
        'master-key',
      ); // initial key material (as bytes)
      final hkdfKey = await HkdfSecretKey.importRawKey(masterKeyData);
      // #endregion hkdf_import_raw_key

      // #region hkdf_derive_bits
      final salt = utf8.encode(
        'unique salt',
      ); // A non-secret salt value (should be random for each derivation)
      final info = utf8.encode('context info'); // Optional context string
      final derivedBits = await hkdfKey.deriveBits(
        256, // derive 256 bits
        Hash.sha256, // use SHA-256 in HKDF
        salt,
        info,
      );
      // #endregion hkdf_derive_bits

      // #region hkdf_import_key
      final key = await AesGcmSecretKey.importRawKey(derivedBits);
      // #endregion hkdf_import_key

      expect(await key.exportRawKey(), orderedEquals(derivedBits));
    });

    test('HKDF validation', () async {
      await derive_key_hkdf.main();
    });

    test('PBKDF2 derive key', () async {
      // #region pbkdf2_import_raw_key
      final password = utf8.encode('correcthorsebatterystaple');
      final pbkdf2Key = await Pbkdf2SecretKey.importRawKey(password);
      // #endregion pbkdf2_import_raw_key

      // #region pbkdf2_derive_bits
      final salt = utf8.encode(
        'unique salt',
      ); // A unique salt for this password (public but should be random)
      final iterations =
          100000; // Number of hash iterations (e.g., 100k or more)
      final derivedBits = await pbkdf2Key.deriveBits(
        256, // derive 256-bit key
        Hash.sha256, // use HMAC-SHA256 as the PRF
        salt,
        iterations,
      );
      // #endregion pbkdf2_derive_bits

      // #region pbkdf2_import_key
      final encryptionKey = await AesGcmSecretKey.importRawKey(derivedBits);
      // #endregion pbkdf2_import_key

      expect(await encryptionKey.exportRawKey(), orderedEquals(derivedBits));
    });

    test('PBKDF2 validation', () async {
      await derive_key_pbkdf2.main();
    });
  });
}
