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

// #region example
import 'dart:convert' show utf8;

import 'package:webcrypto/webcrypto.dart';

Future<void> main() async {
  // Generate an HmacSecretKey.
  final key = await HmacSecretKey.generateKey(Hash.sha256);

  String stringToSign = 'example-string-to-signed';

  // Compute signature.
  final signature = await key.signStream(
    Stream.fromIterable([utf8.encode(stringToSign)]),
  );

  // Verify signature.
  final result = await key.verifyStream(
    signature,
    Stream.fromIterable([utf8.encode(stringToSign)]),
  );
  assert(result == true, 'this signature should be valid');
}

// #endregion
