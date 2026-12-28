# Third-party notices

## D2K — Dynamic2Keenetic

Copyright (c) 2026 Necronicle. [Original project](https://github.com/necronicle/d2k).

New D2K material and modifications after a1e60f12 are covered
by [D2K-PL-1.1](LICENSE) ([English translation](licenses/D2K-PL-1.1.en.txt)).
Earlier contributions under [D2K-PL-1.0](licenses/D2K-PL-1.0.ru.txt) retain those terms.
The following MIT notice applies to previously MIT-licensed material only.
The upstream baseline immediately before the transition is
[f0c91ff3](https://github.com/necronicle/d2k/tree/f0c91ff3c7e4d6b9d624148a6b7fc13db23116b8).
Third-party terms below are unchanged.

## Earlier D2K material under MIT

MIT License

Copyright (c) 2026 Necronicle

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Telegram relay interoperability

The D2K C client uses the Z2K relay protocol. The reference for transport selection and the QUIC stream protocol is [Z2K p-88.26](https://github.com/necronicle/z2k/tree/81d65f72/mtproxy-client), in `relay_transport.go` and `internal/relayquic/stream.go`.

## OpenSSL

The D2K controller and optional Telegram tunnel runtime statically link OpenSSL 3.5.8 from
upstream commit `f4dc4d58b48d346a8270183f89acf826d459b0ca`. OpenSSL is licensed
under the Apache License 2.0. [License text](licenses/Apache-2.0.txt)

`files/tg-roots.pem` contains the public ISRG Root X1 and ISRG Root X2 trust
anchors published by Internet Security Research Group (ISRG) for the relay's
Let's Encrypt certificate chain. Inclusion adds trust anchors without
disabling certificate-chain or hostname verification.

## Web panel: fonts and animation library

- `internal/web/assets/fonts/onest.woff2` — Onest (The Onest Project Authors),
  subset to Latin/Cyrillic; SIL Open Font License 1.1, text in `fonts/OFL-onest.txt`.
- `internal/web/assets/fonts/jbmono.woff2` — JetBrains Mono (The JetBrains Mono
  Project Authors), same subset; SIL Open Font License 1.1, text in `fonts/OFL-jbmono.txt`.
- `internal/web/assets/gsap.js` — GSAP 3.15.0 core with the Flip, MotionPathPlugin,
  DrawSVGPlugin, MorphSVGPlugin, ScrollToPlugin, SplitText, CustomEase and CustomWiggle
  files from the public `gsap` npm package, concatenated unmodified with
  their original copyright headers. Copyright GreenSock; distributed under the GreenSock
  standard "no charge" license, https://gsap.com/standard-license. The panel loads it
  from the router itself; without it the panel works without transitions.


### Google network prefixes used by preflight

`core/google_prefixes.inc` contains Google's public `goog.json` network data (snapshot token 1794384546015). D2K uses the same snapshot as Z2K p-88.30. The DNS admission and IP publication behavior in `z2k-detect/internal/gvsub` was used as a reference for the C implementation. [Google data source](https://www.gstatic.com/ipranges/goog.json) · [Z2K reference revision](https://github.com/necronicle/z2k/tree/ea554c1e3c9d3450498f74bb4edccee888f95862/z2k-detect/internal/gvsub)

## Telegram configuration discovery

D2K (Dynamic2Keenetic) uses the following adapted files for Telegram
configuration discovery in the VPS collector. Source and destination paths
are identical. Original project [D2O](https://github.com/t0fox/d2o), revision
`f7636f01f69861701b7f5a7412de967a77e5650f`.

- `telegram/include/tg_dc_map.h`
- `telegram/include/tg_mtproto.h`
- `telegram/include/tg_mtproto_auth.h`
- `telegram/include/tg_mtproto_discovery.h`
- `telegram/src/dc_map.c`
- `telegram/src/mtproto_auth.c`
- `telegram/src/mtproto_auth_keys.inc`
- `telegram/src/mtproto_config.c`
- `telegram/src/mtproto_crypto.c`
- `telegram/src/mtproto_encrypted.c`
- `telegram/src/mtproto_probe.c`

D2K integrated these files in `f046bda3028d981a2efef086fa47a3f7d4b3ab6b`.
The upstream README at `6899df95fd9a3a2228c5b88ad71eb936f3effb8b` lists MIT.
The attribution below identifies the upstream contributors. It was added
by D2K, not copied from an upstream file header. The applicable version of D2K-PL applies only
to new D2K contributions, without changing upstream rights.

MIT License

Copyright (c) 2026 D2O contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

The gzip inflater is from zlib 1.3.1 at
`https://github.com/madler/zlib`, revision `51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf`.
The license is in `licenses/zlib.txt` and is included in release archives.

## TCP16 measurement data

The destination intervals in `datapath/tcp16_ranges.inc` are derived from
[IPtoASN](https://iptoasn.com/), IPv4 and IPv6 exports dated 2026-12-23.
The underlying data is in the public domain under the
[Open Data Commons PDDL](https://opendatacommons.org/licenses/pddl/1-0/).
The D2K terms apply to our generator and implementation.

Selected public test addresses in `core/profiles/tcp16_controls.inc` are from
[Runnin4ik/dpi-detector, tcp16.json](https://github.com/Runnin4ik/dpi-detector/blob/8d6d25a733f82e97a2aad8435072f8a1e3e43958/tcp16.json).
The following terms cover those data.

```
MIT License

Copyright (c) 2026 Runnin4ik

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Selected test resources in `core/profiles/tcp16_controls.inc` are from
[MarkSinD/freeze-check, targets.tsv](https://github.com/MarkSinD/freeze-check/blob/44d8c813d064315b1bb3dbdc37d9d82125ccc45d/targets.tsv).
The following terms cover those data.

```
MIT License

Copyright (c) 2026 MarkSinD

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
