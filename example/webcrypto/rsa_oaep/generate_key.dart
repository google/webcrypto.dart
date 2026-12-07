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

// ignore_for_file: avoid_print

// #region example
import 'dart:convert' show base64, utf8;

import 'package:pem/pem.dart';
import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate a key-pair.
  final keyPair = await RsaOaepPrivateKey.generateKey(
    4096,
    BigInt.from(65537),
    Hash.sha256,
  );

  // Export public, so Bob can use it
  final spkiPublicKey = await keyPair.publicKey.exportSpkiKey();
  final pemPublicKey = PemCodec(PemLabel.publicKey).encode(spkiPublicKey);
  print(pemPublicKey); // print key in PEM format: -----BEGIN PUBLIC KEY....
  // Alice sends pemPublicKey to Bob

  // Bob can generate a 256 bit symmetric secret key
  final secretKeyToBeShared = await AesGcmSecretKey.generateKey(256);

  // Using publicKey Bob can encrypt secretKeyToBeShared, such that it can
  // only be decrypted with the private key.
  final publicKey = await RsaOaepPublicKey.importSpkiKey(
    PemCodec(PemLabel.publicKey).decode(pemPublicKey),
    Hash.sha256,
  );
  final encryptedRawKey = await publicKey.encryptBytes(
    await secretKeyToBeShared.exportRawKey(),
    label: utf8.encode('shared-key'),
  );
  // Bob sends Alice: encryptedRawKey

  // Given privateKey and encryptedRawKey Alice can decrypt the shared key.
  final sharedRawSecretKey = await keyPair.privateKey.decryptBytes(
    encryptedRawKey,
    label: utf8.encode('shared-key'),
  );
  final sharedSecretKey = await AesGcmSecretKey.importRawKey(
    sharedRawSecretKey,
  );
  // Now both Alice and Bob share a secret key.
  assert(
    base64.encode(await sharedSecretKey.exportRawKey()) ==
        base64.encode(await secretKeyToBeShared.exportRawKey()),
  );
}

// #endregion
