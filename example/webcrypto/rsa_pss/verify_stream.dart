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

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate a key-pair.
  final keyPair = await RsaPssPrivateKey.generateKey(
    4096,
    BigInt.from(65537),
    Hash.sha256,
  );

  // Use the same salt for signing and verifying.
  const saltLength = 256 ~/ 8;

  // Using privateKey Bob can sign a message for Alice.
  final message = 'Hi Alice';
  final signature = await keyPair.privateKey.signStream(
    Stream.fromIterable([utf8.encode(message)]),
    saltLength,
  );

  // Given publicKey and signature Alice can verify the message from Bob.
  final isValid = await keyPair.publicKey.verifyStream(
    signature,
    Stream.fromIterable([utf8.encode(message)]),
    saltLength,
  );
  if (isValid) {
    print('Authentic message from Bob: $message');
  }
}

// #endregion
