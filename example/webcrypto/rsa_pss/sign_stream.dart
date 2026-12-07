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
  // Generate a demo key and encode it as PEM.
  final keyPair = await RsaPssPrivateKey.generateKey(
    4096,
    BigInt.from(65537),
    Hash.sha256,
  );
  final pem = PemCodec(PemLabel.privateKey);
  final encoded = pem.encode(await keyPair.privateKey.exportPkcs8Key());

  // Import private key from binary PEM decoded data.
  List<int> keyData = pem.decode(encoded);
  final privateKey = await RsaPssPrivateKey.importPkcs8Key(
    keyData,
    Hash.sha256,
  );

  // Use the same salt for signing and verifying.
  // In this case we're using the length of the hash function, divided by 8
  // as saltLength must be specified in bytes.
  const saltLength = 256 ~/ 8;

  // Create a signature for message read from a stream.
  final message = 'hello world';
  final signature = await privateKey.signStream(
    Stream.fromIterable([utf8.encode(message)]),
    saltLength,
  );

  print('signature: ${base64.encode(signature)}');
}

// #endregion
