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
import 'dart:convert' show utf8;

import 'package:pem/pem.dart';
import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate a key-pair.
  final keyPair = await RsaPssPrivateKey.generateKey(
    4096,
    BigInt.from(65537),
    Hash.sha256,
  );

  // Export public, so Alice can use it later.
  final spkiPublicKey = await keyPair.publicKey.exportSpkiKey();
  final pemPublicKey = PemCodec(PemLabel.publicKey).encode(spkiPublicKey);
  print(pemPublicKey); // print key in PEM format: -----BEGIN PUBLIC KEY....

  // Use the same saltLength for signing and verifying
  const saltLength = 256 ~/ 8;

  // Sign a message for Alice.
  final message = 'Hi Alice';
  final signature = await keyPair.privateKey.signBytes(
    utf8.encode(message),
    saltLength,
  );

  // On the other side of the world, Alice has written down the pemPublicKey
  // on a trusted piece of paper, but receives the message and signature
  // from an untrusted source (thus, desires to verify the signature).
  final publicKey = await RsaPssPublicKey.importSpkiKey(
    PemCodec(PemLabel.publicKey).decode(pemPublicKey),
    Hash.sha256,
  );
  final isValid = await publicKey.verifyBytes(
    signature,
    utf8.encode(message),
    saltLength,
  );
  if (isValid) {
    print('Authentic message from Bob: $message');
  }
}

// #endregion
