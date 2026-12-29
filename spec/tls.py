"""The questions of the group `tls`: the key schedule and packet protection.

The values are those of the texts of RFC 8448 and RFC 9001. RFC 8448 prints no transcript hash for
the server's Finished, nor for the client's after its Certificate, so those hashes are SHA-256 of
the handshake messages that it prints (RFC 8446, 4.4.1).
"""
import hashlib
import hmac

# RFC 8448, sections 3, 5, 6 and 7.
TRACES = [
    ("simple 1-RTT", {
        "shared": "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d",
        "hs": "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
        "ap": "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13",
        "c hs": "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
        "s hs": "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        "c ap": "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
        "s ap": "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
        "server finished": ("edb7725fa7a3473b031ec8ef65a2485493900138a2b91291407d7951a06110ed",
            "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8",
            "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718"),
        "client finished": ("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13",
            "b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4",
            "a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61"),
    }),
    ("HelloRetryRequest", {
        "shared": "c142ce13ca11b5c2233652e63ad3d97844f1621fbfb9de69d547dc8fedeabeb4",
        "hs": "8aa8e828ec2f8a884fec95a3139de01c15a3daa7ff5bfc3f4bfcc21b438d7bf8",
        "ap": "50f63cbf36b0dd049e7a0ba27d6455745ea2aaac54bb167f9950b2b7ce9509da",
        "c hs": "158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566",
        "s hs": "3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1",
        "c ap": "75ecf4b972525aa0dcd057c9944d4cd5d82671d8843141d7dc2a4ff15a21dc51",
        "s ap": "5c74f87df04225db0f8209c9de6429e49435fdefa7cad61864874d12f31cfc8d",
        "server finished": ("5614a09dfce10c45e7a58394bd6dabbefaa1d838e7f4b74966fada310ef2e77b",
            "e7f8bb3ea4b6c30c4710b3d09c3313658117e70b097e850368e2510ca5631f74",
            "8863e6bfb0420a927fa27f34336a70ae426e968e3eb884945b96856dba3976d1"),
        "client finished": ("50f63cbf36b0dd049e7a0ba27d6455745ea2aaac54bb167f9950b2b7ce9509da",
            "81be4131fbb9b6f4471450846f74fd1e68c5224ba7c2a8677f5c53ad226fdc13",
            "23f52fdb0709a55bd7f79b991f25484087bcfd4d4380b12326a52a28b2e368e1"),
    }),
    ("client authentication", {
        "shared": "7dc114f6475dfa7977be736ef7cbebc48c70329e8e9a74b4d7033c43f9597d4f",
        "hs": "88ebc042bd0d5a643b22fca7a47defd4007dfe184949a6261c596c4e002a74a2",
        "ap": "5177a29af5a17f9b4933e431851d128345366c1720d38f8f0465eeeae6740372",
        "c hs": "cec7a30c6872070f22a7eeb065768db67c45e29533db879908ce6dc66f5911de",
        "s hs": "8b02d3c00442a2722c4098ebe8675b23e801510f0d7ed778d8eb0b8f42a19a5e",
        "c ap": "73c2e890fa8d067258d6d50fa92fe456b098cf00d9727eed91e8892ef4e6f860",
        "s ap": "c49a91faf57f8c545d5048a015bf849ff63942e4a7edcd319f8b438a97c52e21",
        "server finished": ("ab7bb7151312882a263c45d29e2cfb389a64ff781e227d5e5b58976653837d63",
            "4e795cde239d5e190eae441b9e716eeb138549058cdb76fa9aeeaf548aef563e",
            "93b70cdf4781985b96345caac701b4e750d3042df1a689d8faca812251113c11"),
        "client finished": ("c201e184ef389b8239f5d2e374fc2a69bd8d279667ad3f889bfaa665315eab9f",
            "4fddd76bbcb8e30c7261b1db401bb136ed39bce6a4815a2124476e27e6cbcbf6",
            "9afe2ba2f63a09d229d8a429e5b37ffd9fcc73bdb5911b82425972aa2892440f"),
    }),
    ("compatibility mode", {
        "shared": "eef790559077db5bb63b6684e4169f051e8fb34ce59bafce2f9c8ee68cc4eb79",
        "hs": "745c55bac399310b7b5a7c81a2c130b4d56dff6f68c3ab477857601e01f1f8d1",
        "ap": "0707dcac7b2fa428cc7f691694a2590c806aaa5c0cf5087ed5385012e7f96cd4",
        "c hs": "2c3cb24a1081edb59518ee6861e89a6b72b3801afe7713e4cbbc21c0795bf831",
        "s hs": "cace3d555cc1c577cf970cff28cf978d6a9800085442e18d695b50f3151d18c8",
        "c ap": "743e4c6b56cf3909d1b06d01956ccd2c4b37758449aec41d98dae44924eaa299",
        "s ap": "b6b8144aa335ed3059c0c9c8f0ecabf7afc94af6643bdecdfd9210188fab7451",
        "server finished": ("84f6da398addc92323375433a00768c17c85d4d118931aa57aceb1aa18a1a61f",
            "2c9f72f27b81e7df668caccd49371f1286d411e16c8ccc1c0d9aed72cbbdc080",
            "c8c3a8f1bff5274061f4bc3a7caffbdc9616094ca625caa65f8e76ed46db74d3"),
        "client finished": ("0707dcac7b2fa428cc7f691694a2590c806aaa5c0cf5087ed5385012e7f96cd4",
            "77341abc8c0ffab5180736713e41d2f665c410a404c8c21edcd948a4440fd80c",
            "692cab155cc6c100ead60733d0617f6fb09b71aa1e8c9accbbbc9e8ed336c1dd"),
    }),
]
# RFC 9001, A.2 and A.3.
CLIENT_FRAMES = (
    "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c000004130113"
    "02010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d00170018001000070005"
    "04616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce1"
    "5d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c0002400100"
    "3900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806"
    "048000ffff"
)
CLIENT_PACKET = (
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c"
    "0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c"
    "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89"
    "eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208"
    "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e"
    "610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db"
    "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7"
    "961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556"
    "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7"
    "fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00"
    "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf"
    "330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd"
    "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff2"
    "8f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd"
    "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd"
    "d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e"
    "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a07"
    "1b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2"
    "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499d"
    "bd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e"
    "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723"
    "c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab"
    "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905dd"
    "f3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064"
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934"
)
SERVER_FRAMES = (
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200"
    "130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
    "020304"
)
SERVER_PACKET = (
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb3"
    "8cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
    "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee"
)
# (section, label, secret, context, expanded)
EXPANDS = [
    (3, "derived", "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"),
    (3, "c hs traffic", "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
        "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
        "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"),
    (3, "s hs traffic", "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
        "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
        "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"),
    (3, "derived", "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4"),
    (3, "key", "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        "",
        "3fce516009c21727d0f2e4e86ee403bc"),
    (3, "iv", "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        "",
        "5d313eb2671276ee13000b30"),
    (3, "finished", "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        "",
        "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8"),
    (3, "c ap traffic", "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
        "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13",
        "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"),
    (3, "s ap traffic", "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
        "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13",
        "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"),
    (3, "exp master", "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
        "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13",
        "fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50"),
    (3, "key", "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
        "",
        "9f02283b6c9c07efc26bb9f2ac92e356"),
    (3, "iv", "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643",
        "",
        "cf782b88dd83549aadf1e984"),
    (3, "key", "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
        "",
        "dbfaa693d1762c5b666af5d950258d01"),
    (3, "iv", "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
        "",
        "5bd3c71b836e0b76bb73265f"),
    (3, "finished", "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21",
        "",
        "b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4"),
    (3, "key", "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
        "",
        "17422dda596ed5d9acd890e3c63f5051"),
    (3, "iv", "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5",
        "",
        "5b78923dee08579033e523d9"),
    (3, "res master", "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
        "209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d",
        "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c"),
    (3, "resumption", "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c",
        "0000",
        "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3"),
    (5, "c hs traffic", "ce022e5e6e81e50736d773f2d3adfce8220d049bf510f0dbfac927ef4243b148",
        "8aa8e828ec2f8a884fec95a3139de01c15a3daa7ff5bfc3f4bfcc21b438d7bf8",
        "158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566"),
    (5, "s hs traffic", "ce022e5e6e81e50736d773f2d3adfce8220d049bf510f0dbfac927ef4243b148",
        "8aa8e828ec2f8a884fec95a3139de01c15a3daa7ff5bfc3f4bfcc21b438d7bf8",
        "3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1"),
    (5, "derived", "ce022e5e6e81e50736d773f2d3adfce8220d049bf510f0dbfac927ef4243b148",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ad1cbcd3a0dc7053eeb3ed3a47901d16a9fc63a73c64beb567481a7dfb3a2cb3"),
    (5, "key", "3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1",
        "",
        "4646bfac1712c426cd78d8a24a8a6f6b"),
    (5, "iv", "3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1",
        "",
        "c7d395c08d62f297d13768ea"),
    (5, "finished", "3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1",
        "",
        "e7f8bb3ea4b6c30c4710b3d09c3313658117e70b097e850368e2510ca5631f74"),
    (5, "c ap traffic", "1131545d0baf79ddce9b87f06945781a57dd18ef378dcd2060f8f9a569027ed8",
        "50f63cbf36b0dd049e7a0ba27d6455745ea2aaac54bb167f9950b2b7ce9509da",
        "75ecf4b972525aa0dcd057c9944d4cd5d82671d8843141d7dc2a4ff15a21dc51"),
    (5, "s ap traffic", "1131545d0baf79ddce9b87f06945781a57dd18ef378dcd2060f8f9a569027ed8",
        "50f63cbf36b0dd049e7a0ba27d6455745ea2aaac54bb167f9950b2b7ce9509da",
        "5c74f87df04225db0f8209c9de6429e49435fdefa7cad61864874d12f31cfc8d"),
    (5, "exp master", "1131545d0baf79ddce9b87f06945781a57dd18ef378dcd2060f8f9a569027ed8",
        "50f63cbf36b0dd049e7a0ba27d6455745ea2aaac54bb167f9950b2b7ce9509da",
        "7c06d3ae106a3a374ace4837b3985cac67780a6e2c5c04b58319d584df09d223"),
    (5, "key", "5c74f87df04225db0f8209c9de6429e49435fdefa7cad61864874d12f31cfc8d",
        "",
        "f27a5d97bd25550c4823b0f3e5d29388"),
    (5, "iv", "5c74f87df04225db0f8209c9de6429e49435fdefa7cad61864874d12f31cfc8d",
        "",
        "0dd631f7b71cbbc797c35fe7"),
    (5, "key", "158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566",
        "",
        "2f1f918663d590e7421149a29d94b0b6"),
    (5, "iv", "158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566",
        "",
        "414d5485235e1a688793bd74"),
    (5, "finished", "158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566",
        "",
        "81be4131fbb9b6f4471450846f74fd1e68c5224ba7c2a8677f5c53ad226fdc13"),
    (5, "key", "75ecf4b972525aa0dcd057c9944d4cd5d82671d8843141d7dc2a4ff15a21dc51",
        "",
        "a7eb2a0525eb4331d58fcbf9f7ca2e9c"),
    (5, "iv", "75ecf4b972525aa0dcd057c9944d4cd5d82671d8843141d7dc2a4ff15a21dc51",
        "",
        "86e8be227c1bd2b3e39cb444"),
    (5, "res master", "1131545d0baf79ddce9b87f06945781a57dd18ef378dcd2060f8f9a569027ed8",
        "0e8b349158b855fdcd0c11dbbc4e83e43caa6e483c6c65df53151888e50165f4",
        "09170c6d472721566f9cf99b08699daff561ec8fb22d5a32c3f94ce009b69975"),
    (6, "c hs traffic", "d995243674fb6400d7d37bc0e9861bdbd9ed095601dcf2994874f2803de22e39",
        "88ebc042bd0d5a643b22fca7a47defd4007dfe184949a6261c596c4e002a74a2",
        "cec7a30c6872070f22a7eeb065768db67c45e29533db879908ce6dc66f5911de"),
    (6, "s hs traffic", "d995243674fb6400d7d37bc0e9861bdbd9ed095601dcf2994874f2803de22e39",
        "88ebc042bd0d5a643b22fca7a47defd4007dfe184949a6261c596c4e002a74a2",
        "8b02d3c00442a2722c4098ebe8675b23e801510f0d7ed778d8eb0b8f42a19a5e"),
    (6, "derived", "d995243674fb6400d7d37bc0e9861bdbd9ed095601dcf2994874f2803de22e39",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "74575526b07c81a9c1b17e6b34e0e6d084747a61f396f597ebb92c0736ec60e8"),
    (6, "key", "8b02d3c00442a2722c4098ebe8675b23e801510f0d7ed778d8eb0b8f42a19a5e",
        "",
        "6cb6e60619d8c7355c5d4c4bc2be90d5"),
    (6, "iv", "8b02d3c00442a2722c4098ebe8675b23e801510f0d7ed778d8eb0b8f42a19a5e",
        "",
        "64f239530c3b888fde85e0be"),
    (6, "finished", "8b02d3c00442a2722c4098ebe8675b23e801510f0d7ed778d8eb0b8f42a19a5e",
        "",
        "4e795cde239d5e190eae441b9e716eeb138549058cdb76fa9aeeaf548aef563e"),
    (6, "c ap traffic", "57c15d7b9d441b3d40a9c6ea8a3d730e07b3a1ea7a3339ed7070b9a74a3f4f28",
        "5177a29af5a17f9b4933e431851d128345366c1720d38f8f0465eeeae6740372",
        "73c2e890fa8d067258d6d50fa92fe456b098cf00d9727eed91e8892ef4e6f860"),
    (6, "s ap traffic", "57c15d7b9d441b3d40a9c6ea8a3d730e07b3a1ea7a3339ed7070b9a74a3f4f28",
        "5177a29af5a17f9b4933e431851d128345366c1720d38f8f0465eeeae6740372",
        "c49a91faf57f8c545d5048a015bf849ff63942e4a7edcd319f8b438a97c52e21"),
    (6, "exp master", "57c15d7b9d441b3d40a9c6ea8a3d730e07b3a1ea7a3339ed7070b9a74a3f4f28",
        "5177a29af5a17f9b4933e431851d128345366c1720d38f8f0465eeeae6740372",
        "052e39795e5f2be6e4e0974cfdd86c6a7afe3e57e5589810a3cccf642958beb2"),
    (6, "key", "c49a91faf57f8c545d5048a015bf849ff63942e4a7edcd319f8b438a97c52e21",
        "",
        "88b3123ddecadf8c1ba298e2c18176b0"),
    (6, "iv", "c49a91faf57f8c545d5048a015bf849ff63942e4a7edcd319f8b438a97c52e21",
        "",
        "4e0978513f9de8327c08e4f3"),
    (6, "key", "cec7a30c6872070f22a7eeb065768db67c45e29533db879908ce6dc66f5911de",
        "",
        "916948f728d9823fa41a004d083f217f"),
    (6, "iv", "cec7a30c6872070f22a7eeb065768db67c45e29533db879908ce6dc66f5911de",
        "",
        "64153d79bac9ea10ca5a0a88"),
    (6, "finished", "cec7a30c6872070f22a7eeb065768db67c45e29533db879908ce6dc66f5911de",
        "",
        "4fddd76bbcb8e30c7261b1db401bb136ed39bce6a4815a2124476e27e6cbcbf6"),
    (6, "key", "73c2e890fa8d067258d6d50fa92fe456b098cf00d9727eed91e8892ef4e6f860",
        "",
        "cdc09c806aa8f86dfcd51efc44a0c039"),
    (6, "iv", "73c2e890fa8d067258d6d50fa92fe456b098cf00d9727eed91e8892ef4e6f860",
        "",
        "6ef852e78b46d913668e53e7"),
    (6, "res master", "57c15d7b9d441b3d40a9c6ea8a3d730e07b3a1ea7a3339ed7070b9a74a3f4f28",
        "391d004bd84c831b1582444414b4dc8064010ecc76f37f88bfeb1e88fe135c25",
        "1006dccbf40eb4eb978bff0392a9e452a4fbad58aa14784d5a241c6b49daccfb"),
    (7, "c hs traffic", "f91761354a67e9b07c6dcc3a55707efa69c4519d8040e5f215121e0df69afa4a",
        "745c55bac399310b7b5a7c81a2c130b4d56dff6f68c3ab477857601e01f1f8d1",
        "2c3cb24a1081edb59518ee6861e89a6b72b3801afe7713e4cbbc21c0795bf831"),
    (7, "s hs traffic", "f91761354a67e9b07c6dcc3a55707efa69c4519d8040e5f215121e0df69afa4a",
        "745c55bac399310b7b5a7c81a2c130b4d56dff6f68c3ab477857601e01f1f8d1",
        "cace3d555cc1c577cf970cff28cf978d6a9800085442e18d695b50f3151d18c8"),
    (7, "derived", "f91761354a67e9b07c6dcc3a55707efa69c4519d8040e5f215121e0df69afa4a",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "5da12dc47835ba73fdd994b14ab7e63cc63f0d79162f6756e9a46756c8b2b642"),
    (7, "key", "cace3d555cc1c577cf970cff28cf978d6a9800085442e18d695b50f3151d18c8",
        "",
        "041091fdab29f2c8abfb156dc5fc8d54"),
    (7, "iv", "cace3d555cc1c577cf970cff28cf978d6a9800085442e18d695b50f3151d18c8",
        "",
        "7464d791685de05998fcbadb"),
    (7, "finished", "cace3d555cc1c577cf970cff28cf978d6a9800085442e18d695b50f3151d18c8",
        "",
        "2c9f72f27b81e7df668caccd49371f1286d411e16c8ccc1c0d9aed72cbbdc080"),
    (7, "c ap traffic", "628112dae2f702488063e42de6c850a5c0820b90903e00abc31875da03d4bc5b",
        "0707dcac7b2fa428cc7f691694a2590c806aaa5c0cf5087ed5385012e7f96cd4",
        "743e4c6b56cf3909d1b06d01956ccd2c4b37758449aec41d98dae44924eaa299"),
    (7, "s ap traffic", "628112dae2f702488063e42de6c850a5c0820b90903e00abc31875da03d4bc5b",
        "0707dcac7b2fa428cc7f691694a2590c806aaa5c0cf5087ed5385012e7f96cd4",
        "b6b8144aa335ed3059c0c9c8f0ecabf7afc94af6643bdecdfd9210188fab7451"),
    (7, "exp master", "628112dae2f702488063e42de6c850a5c0820b90903e00abc31875da03d4bc5b",
        "0707dcac7b2fa428cc7f691694a2590c806aaa5c0cf5087ed5385012e7f96cd4",
        "fb69121cea334db459e12272d179baca2369b643d11a6ac72b8b27a5c964feb1"),
    (7, "key", "b6b8144aa335ed3059c0c9c8f0ecabf7afc94af6643bdecdfd9210188fab7451",
        "",
        "edc4cbd0041c28cc7167441d7ca53e6a"),
    (7, "iv", "b6b8144aa335ed3059c0c9c8f0ecabf7afc94af6643bdecdfd9210188fab7451",
        "",
        "bf6c7d8e0a9545b427dcf139"),
    (7, "key", "2c3cb24a1081edb59518ee6861e89a6b72b3801afe7713e4cbbc21c0795bf831",
        "",
        "62d13c13ffd7402fc1c09e3d163665cb"),
    (7, "iv", "2c3cb24a1081edb59518ee6861e89a6b72b3801afe7713e4cbbc21c0795bf831",
        "",
        "7166f20028bf146dcfbd5a40"),
    (7, "finished", "2c3cb24a1081edb59518ee6861e89a6b72b3801afe7713e4cbbc21c0795bf831",
        "",
        "77341abc8c0ffab5180736713e41d2f665c410a404c8c21edcd948a4440fd80c"),
    (7, "key", "743e4c6b56cf3909d1b06d01956ccd2c4b37758449aec41d98dae44924eaa299",
        "",
        "33d7f9709756c966488ad4438437e673"),
    (7, "iv", "743e4c6b56cf3909d1b06d01956ccd2c4b37758449aec41d98dae44924eaa299",
        "",
        "c5f30d34b0e91b7d6c8eea65"),
    (7, "res master", "628112dae2f702488063e42de6c850a5c0820b90903e00abc31875da03d4bc5b",
        "a021d3a05bd418a772813875ef79b0af68c5123215427ab7333f8c27722a9fd5",
        "0b5d4407cea0a42a3a81dd477647b7fe9180db297e5114f1ad8796b4dc475004"),
]
# RFC 8448, section 4, which resumes the connection of section 3.
RESUMED = {
    "psk": "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3",
    "nonce": "0000",
    "prefix": "63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14",
    "binder": "3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d",
    "hello": "08ad0fa05d7c7233b1775ba2ff9f4c5b8b59276b7f227f13a976245f5d960913",
    "c e": "3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62",
    "shared": "f44194756ff9ec9d25180635d66ea6824c6ab3bf179977be37f723570e7ccb2e",
    "hs": "f736cb34fe25e701551bee6fd24c1cc7102a7daf9405cb15d97aafe16f757d03",
    "ap": "b0aeffc46a2cfe33114e6fd7d51f9f04b1ca3c497dab08934a774a9d9ad7dbf3",
    "c hs": "2faac08f851d35fea3604fcb4de82dc62c9b164a70974d0462e27f1ab278700f",
    "s hs": "fe927ae271312e8bf0275b581c54eef020450dc4ecffaa05a1a35d27518e7803",
    "c ap": "2abbf2b8e381d23dbebe1dd2a7d16a8bf484cb4950d23fb7fb7fa8547062d9a1",
    "s ap": "cc21f1bf8feb7dd5fa505bd9c4b468a9984d554a993dc49e6d285598fb672691",
}
# The hash up to the client's Finished and the resumption master secret, of sections 3 and 4.
RESUMPTION = [
    ("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d",
     "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c"),
    ("c3c122e0bd907a4a3ff6112d8fd53dbf89c773d9552e8b6b9d56d361b3a97bf6",
     "5e95bdf1f89005ea2e9aa0ba85e728e3c19c5fe0c699e3f5bee59faebd0b5406"),
]

# RFC 9001, appendix A. The headers are unprotected.
DCID = "8394c8f03e515708"
CLIENT_SECRET = "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
SERVER_SECRET = "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
CLIENT_KEYS = ("1f369613dd76d5467730efcbe3b1a22d" "fa044b2f42a3fd3b46fb255c" "9f50449e04a0e810283a1e9933adedd2")
SERVER_KEYS = ("cf3a5331653c364c88f0f379b6067e37" "0ac1493ca1905853b0bba03e" "c206b8d9b9f0f37644430b490eeaa314")
CLIENT_HEADER = "c300000001088394c8f03e5157080000449e00000002"
SERVER_HEADER = "c1000000010008f067a5502a4262b50040750001"
# A.5.
CHACHA_SECRET = "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"
CHACHA_KEY = "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"
CHACHA_IV = "e0459b3474bdd0e44a41c144"
CHACHA_HP = "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"
CHACHA_KU = "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"
CHACHA_NONCE = "e0459b3474bdd0e46d417eb0"
CHACHA_PACKET = "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"

# draft-ietf-quic-multipath-21, figure 3: path ID 3, packet number 54321.
DRAFT_IV = "6b26114b9cba2b63a9e8dd4f"
DRAFT_NONCE = "6b2611489cba2b63a9e8097e"


def chacha_block(key, counter, nonce):
    """RFC 8439, 2.3."""
    words = lambda data: [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]
    start = words(b"expand 32-byte k") + words(key) + [counter] + words(nonce)
    state = list(start)
    rotate = lambda value, by: (value << by | value >> (32 - by)) & 0xffffffff
    for _ in range(10):
        for a, b, c, d in [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]:
            for x, y, z, by in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)]:
                state[x] = (state[x] + state[y]) & 0xffffffff
                state[z] = rotate(state[z] ^ state[x], by)
    return b"".join(((a + b) & 0xffffffff).to_bytes(4, "little") for a, b in zip(state, start))


def chacha_seal(key, nonce, aad, data):
    """RFC 8439, 2.8: the ciphertext and the tag."""
    stream = b"".join(chacha_block(key, 1 + i, nonce) for i in range((len(data) + 63) // 64))
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    once = chacha_block(key, 0, nonce)[:32]
    r = int.from_bytes(once[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    pad = lambda part: part + bytes(-len(part) % 16)
    message = pad(aad) + pad(cipher) + len(aad).to_bytes(8, "little") + len(cipher).to_bytes(8, "little")
    total = 0
    for i in range(0, len(message), 16):
        total = (total + int.from_bytes(message[i:i + 16] + b"\x01", "little")) * r % (2**130 - 5)
    tag = (total + int.from_bytes(once[16:], "little")) % 2**128
    return cipher + tag.to_bytes(16, "little")


def chacha_open(key, nonce, aad, sealed):
    """The data, or None if the tag is another."""
    data = chacha_seal(key, nonce, aad, sealed[:-16])[:-16]
    return data if chacha_seal(key, nonce, aad, data) == sealed else None


def ticket_cipher(key, salt):
    """The key and the nonce of one ticket (docs/tls.md)."""
    hash_ = lambda key, data: hmac.new(key, data, hashlib.sha256).digest()
    label = lambda size, text: size.to_bytes(2, "big") + bytes([len(text)]) + text + b"\0\1"
    secret = hash_(salt, key)
    return hash_(secret, label(32, b"tls13 ticket key")), hash_(secret, label(12, b"tls13 ticket iv"))[:12]


def ticket(key, salt, suite, issued, age_add, psk, terms=b"", form=1):
    """`terms`: what early data relies on, if the server takes any (docs/early-data.md)."""
    content = bytes([form]) + suite.to_bytes(2, "big") + issued.to_bytes(8, "big") + age_add.to_bytes(4, "big") + psk + terms
    return salt + chacha_seal(*ticket_cipher(key, salt), b"", content)


def open_ticket(key, sealed):
    """(suite, time, age_add, PSK, terms) of a ticket of this key, or None."""
    if len(sealed) < 32 or (content := chacha_open(*ticket_cipher(key, sealed[:16]), b"", sealed[16:])) is None:
        return None
    number = lambda start, end: int.from_bytes(content[start:end], "big")
    suite = number(1, 3)
    end = 15 + {0x1301: 32, 0x1302: 48, 0x1303: 32}.get(suite, len(content))
    if content[:1] != b"\1" or len(content) not in (end, end + 32):
        return None
    return suite, number(3, 11), number(11, 15), content[15:end], content[end:]


def varint(number):
    """RFC 9000, 16."""
    size = next(size for size in range(4) if number < 1 << (8 << size) - 2)
    return (number | size << (8 << size) - 2).to_bytes(1 << size, "big")


def parameter(number, value):
    """A transport parameter (RFC 9000, 18)."""
    data = varint(value) if isinstance(value, int) else value
    return varint(number) + varint(len(data)) + data


def parameters(values):
    return b"".join(parameter(number, value) for number, value in values.items())


# What early data takes over from the connection before (RFC 9000, 7.4.1; RFC 9221, 3), in the order it is written in.
KEPT = {
    0x01: 30_000, 0x03: 1472, 0x04: 1 << 20, 0x05: 70_000, 0x06: 80_000, 0x07: 90_000, 0x08: 100, 0x09: 3, 0x0C: b"", 0x0E: 8,
    0x20: 65535,
}
# What it does not (RFC 9000, 7.4.1; RFC 10069, 2.1), and what nobody knows.
DROPPED = {
    0x00: b"original", 0x02: bytes(range(16)), 0x0A: 5, 0x0B: 40, 0x0D: bytes(24) + b"\4four" + bytes(16), 0x0F: b"source",
    0x10: b"retry", 0x3E: 7, 0x1A2B: b"grease",
}


def early_parameters():
    """(name, the parameters of a server, what early data keeps of them or None if they cannot be read)."""
    everything = {**DROPPED, **KEPT}
    yield "no parameters", b"", b""
    yield "every parameter", parameters(everything), parameters(KEPT)
    yield "every parameter from behind", parameters(dict(reversed(everything.items()))), parameters(KEPT)
    for number, value in everything.items():
        alone = parameter(number, value)
        yield f"parameter {number:#x} alone", alone, alone if number in KEPT else b""
        yield f"parameter {number:#x} twice", alone * 2, None
        yield f"parameter {number:#x} cut short", alone[:-1], None
        if isinstance(value, int):
            long = value.to_bytes(8, "big")
            yield f"parameter {number:#x} in eight bytes", parameter(number, bytes([long[0] | 0xC0]) + long[1:]), alone if number in KEPT else b""
            yield f"parameter {number:#x} with a byte behind", parameter(number, varint(value) + b"\0"), None
            if number not in (0x03, 0x0E):
                yield f"parameter {number:#x} of 0", parameter(number, 0), b""
    yield "the values that hold without a parameter", parameters({0x03: 65527, 0x0E: 2, 0x0A: 3, 0x0B: 25}), b""
    yield "a datagram of 1,199 bytes at most", parameter(0x03, 1199), None
    yield "one connection ID", parameter(0x0E, 1), None


def chacha_packet(nonce, header, pn_offset, payload):
    """A protected 1-RTT packet of the keys of A.5 (RFC 9001, 5.3 and 5.4)."""
    packet = bytearray(header + chacha_seal(bytes.fromhex(CHACHA_KEY), nonce, header, payload))
    sample = bytes(packet[pn_offset + 4:pn_offset + 20])
    mask = chacha_block(bytes.fromhex(CHACHA_HP), int.from_bytes(sample[:4], "little"), sample[4:])[:5]
    packet[0] ^= mask[0] & 0x1f
    for i in range(len(header) - pn_offset):
        packet[pn_offset + i] ^= mask[1 + i]
    return packet.hex()


def multipath():
    """The draft prints a nonce for an IV that no secret gives, so the packet takes from it what it
    adds to the IV, and puts that on the IV of A.5."""
    xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
    # The nonce of this function is right for A.5.
    assert chacha_packet(bytes.fromhex(CHACHA_NONCE), bytes.fromhex("4200bff4"), 1, b"\x01") == CHACHA_PACKET
    # 1. What path ID 3 and packet number 54321 add to an IV.
    added = xor(bytes.fromhex(DRAFT_IV), bytes.fromhex(DRAFT_NONCE))
    # 2. The nonce of the same path and number with the IV of A.5.
    nonce = xor(bytes.fromhex(CHACHA_IV), added)
    # 3. A short header with the number in 2 bytes, and a PING with two bytes of PADDING.
    header, payload = "41d431", "010000"
    # 4. Packet and header protection.
    packet = chacha_packet(nonce, bytes.fromhex(header), 1, bytes.fromhex(payload))
    common = ("chacha20poly1305", "sha256", CHACHA_SECRET)
    yield "multipath nonce, seal", ("quic-seal", *common, 3, 54321, 1, header + payload), packet
    yield "multipath nonce, open", ("quic-open", *common, 3, "-", 1, packet), header + payload
    yield "multipath nonce, other path", ("quic-open", *common, 2, "-", 1, packet), "no"
    yield "multipath nonce, no path", ("quic-open", *common, "-", "-", 1, packet), "no"


def key_phase():
    """A packet with the key phase bit belongs to the next keys (RFC 9001, 6), so neither these nor those of the
    next secret open it, which are asked for by themselves."""
    header, payload = "4600bff4", "010000"
    packet = chacha_packet(bytes.fromhex(CHACHA_NONCE), bytes.fromhex(header), 1, bytes.fromhex(payload))
    common = ("chacha20poly1305", "sha256", CHACHA_SECRET, "-")
    yield "key phase, seal", ("quic-seal", *common, 654360564, 1, header + payload), packet
    yield "key phase, open", ("quic-open", *common, 654360563, 1, packet), "no"


def resumption():
    """The second connection of RFC 8448 from the first, and the first as one whose PSK is zeros (RFC 8446, 7.1)."""
    first = dict(TRACES)["simple 1-RTT"]
    for name, psk, trace, (transcript, secret) in [
        ("section 3", "00" * 32, first, RESUMPTION[0]), ("section 4", RESUMED["psk"], RESUMED, RESUMPTION[1]),
    ]:
        secrets = trace["c hs"] + trace["s hs"] + trace["c ap"] + trace["s ap"] + secret
        yield f"RFC 8448 {name}, secrets with a PSK", (
            "tls-psk", "sha256", psk, trace["shared"], trace["hs"], trace["ap"], transcript), secrets
    yield "RFC 8448 section 4, binder", ("tls-binder", "sha256", RESUMED["psk"], RESUMED["prefix"]), RESUMED["binder"]
    yield "RFC 8448 section 4, early data", ("tls-early", "sha256", RESUMED["psk"], RESUMED["hello"]), RESUMED["c e"]
    yield "RFC 8448 section 3, secret of the ticket", (
        "tls-ticket-secret", "sha256", RESUMPTION[0][1], RESUMED["nonce"]), RESUMED["psk"]
    for wrong in [CHACHA_SECRET[2:], CHACHA_SECRET + "00", "-"]:
        for at in [2, 4, 5, 6]:
            words = ["tls-psk", "sha256", *[CHACHA_SECRET] * 5]
            words[at] = wrong
            yield f"argument {at} of tls-psk of another length", tuple(words), "no"
        yield "PSK for a binder of another length", ("tls-binder", "sha256", wrong, CHACHA_SECRET), "no"
        yield "transcript for a binder of another length", ("tls-binder", "sha256", CHACHA_SECRET, wrong), "no"
        yield "PSK for early data of another length", ("tls-early", "sha256", wrong, CHACHA_SECRET), "no"
        yield "ClientHello for early data of another length", ("tls-early", "sha256", CHACHA_SECRET, wrong), "no"
        yield "resumption master secret of another length", ("tls-ticket-secret", "sha256", wrong, "00"), "no"


def terms(alpn, kept):
    """What a ticket says of early data (docs/early-data.md)."""
    return hashlib.sha256(bytes([len(alpn)]) + alpn + kept).digest()


def early_data():
    for name, encoded, kept in early_parameters():
        words = [(part.hex() or "-") for part in [encoded, kept or b""]]
        yield f"early data keeps of {name}", ("tls-early-params", words[0]), "no" if kept is None else words[1]
        for alpn in [b"h3", b"", bytes(255)]:
            yield f"terms of {len(alpn)} bytes of ALPN and {name}", ("tls-early-terms", alpn.hex() or "-", words[0]), (
                "no" if kept is None else terms(alpn, kept).hex())


def tickets():
    """No text has values for these, so they are worked out here after docs/tls.md."""
    key, salt, early = bytes(range(32)), bytes(range(100, 116)), bytes(range(50, 82))
    good = None
    for suite, size in [(0x1301, 32), (0x1302, 48), (0x1303, 32)]:
        for issued, age_add in [(0, 0), (1_800_000_000_123, 0x89ABCDEF), (2**64 - 1, 2**32 - 1)]:
            psk = bytes(range(200, 200 + size))
            for how, terms_ in [("for early data ", early), ("", b"")]:
                good = ticket(key, salt, suite, issued, age_add, psk, terms_)
                assert open_ticket(key, good) == (suite, issued, age_add, psk, terms_)
                name = f"ticket {how}of {suite:#06x} from {issued}"
                words = f"{suite:04x} {issued} {age_add} {psk.hex()} {terms_.hex()}".strip()
                yield f"{name}, seal", ("ticket-seal", key.hex(), salt.hex(), *words.split()), good.hex()
                yield f"{name}, open", ("ticket-open", key.hex(), good.hex()), words
    for at in range(len(good)):
        damaged = good[:at] + bytes([good[at] ^ 1 << at % 8]) + good[at + 1:]
        yield f"ticket with a change at {at}", ("ticket-open", key.hex(), damaged.hex()), "no"
        yield f"ticket of {at} bytes", ("ticket-open", key.hex(), good[:at].hex()), "no"
    yield "ticket with a byte behind", ("ticket-open", key.hex(), good.hex() + "00"), "no"
    yield "ticket of another key", ("ticket-open", bytes(32).hex(), good.hex()), "no"
    psk = bytes(32)
    for name, sealed in [
        ("of another form", ticket(key, salt, 0x1301, 1, 2, psk, form=2)), ("of an unknown suite", ticket(key, salt, 0x1304, 1, 2, psk)),
        ("with a PSK a byte short", ticket(key, salt, 0x1301, 1, 2, psk[1:])), ("with a PSK a byte long", ticket(key, salt, 0x1301, 1, 2, psk + b"0")),
        ("with a PSK of the other hash", ticket(key, salt, 0x1302, 1, 2, psk)), ("without a PSK", ticket(key, salt, 0x1301, 1, 2, b"")),
        ("without content", salt + chacha_seal(*ticket_cipher(key, salt), b"", b"")),
        ("with terms a byte short", ticket(key, salt, 0x1301, 1, 2, psk, early[1:])),
        ("with terms a byte long", ticket(key, salt, 0x1301, 1, 2, psk, early + b"0")),
    ]:
        yield f"ticket {name}", ("ticket-open", key.hex(), sealed.hex()), "no"
    content = ("1301", 1, 2, psk.hex())
    yield "key of 31 bytes to seal a ticket", ("ticket-seal", key[1:].hex(), salt.hex(), *content), "no"
    yield "salt of 15 bytes", ("ticket-seal", key.hex(), salt[1:].hex(), *content), "no"
    yield "PSK of 31 bytes to seal", ("ticket-seal", key.hex(), salt.hex(), *content[:3], psk[1:].hex()), "no"
    yield "terms of 31 bytes to seal", ("ticket-seal", key.hex(), salt.hex(), *content, early[1:].hex()), "no"
    yield "key of 31 bytes to open a ticket", ("ticket-open", key[1:].hex(), good.hex()), "no"


def lengths():
    """A secret and a hash of the transcript are as long as the hash."""
    for wrong in [CHACHA_SECRET[2:], CHACHA_SECRET + "00", ""]:
        name = f"{len(wrong) // 2} bytes instead of 32"
        yield f"secret of {name}", ("tls-expand", "sha256", wrong, "6b6579", "-", 16), "no"
        yield f"transcript of {name}", ("tls-secrets", "sha256", CHACHA_SECRET, wrong, CHACHA_SECRET), "no"
        yield f"second transcript of {name}", ("tls-secrets", "sha256", CHACHA_SECRET, CHACHA_SECRET, wrong), "no"
        yield f"secret for Finished of {name}", ("tls-finished", "sha256", wrong, CHACHA_SECRET), "no"
        yield f"transcript for Finished of {name}", ("tls-finished", "sha256", CHACHA_SECRET, wrong), "no"
        yield f"secret for keys of {name}", ("quic-keys", "chacha20poly1305", "sha256", wrong), "no"
        yield f"secret to update of {name}", ("quic-next", "sha256", wrong), "no"
        yield f"secret to seal of {name}", ("quic-seal", "chacha20poly1305", "sha256", wrong, "-", 1, 1, "4200bff401"), "no"
        yield f"secret to open of {name}", ("quic-open", "chacha20poly1305", "sha256", wrong, "-", "-", 1, CHACHA_PACKET), "no"


def questions():
    for number, label, secret, context, expanded in EXPANDS:
        yield f"RFC 8448 section {number}, {label}", (
            "tls-expand", "sha256", secret, label.encode().hex(), context, len(expanded) // 2), expanded
    for name, trace in TRACES:
        secrets = trace["c hs"] + trace["s hs"] + trace["c ap"] + trace["s ap"]
        yield f"{name}, secrets", ("tls-secrets", "sha256", trace["shared"], trace["hs"], trace["ap"]), secrets
        for side in ["server", "client"]:
            transcript, _, expected = trace[f"{side} finished"]
            yield f"{name}, {side} Finished", ("tls-finished", "sha256", trace[f"{side[0]} hs"], transcript), expected

    yield "A.1 secrets", ("quic-initial", DCID), CLIENT_SECRET + SERVER_SECRET
    yield "A.1 client keys", ("quic-keys", "aes128gcm", "sha256", CLIENT_SECRET), CLIENT_KEYS
    yield "A.1 server keys", ("quic-keys", "aes128gcm", "sha256", SERVER_SECRET), SERVER_KEYS
    yield "A.5 keys", ("quic-keys", "chacha20poly1305", "sha256", CHACHA_SECRET), CHACHA_KEY + CHACHA_IV + CHACHA_HP
    yield "A.5 ku", ("quic-next", "sha256", CHACHA_SECRET), CHACHA_KU

    client = CLIENT_HEADER + CLIENT_FRAMES + "00" * (1162 - len(CLIENT_FRAMES) // 2)
    packets = [
        ("A.2", "aes128gcm", CLIENT_SECRET, 2, "-", 18, client, CLIENT_PACKET),
        ("A.3", "aes128gcm", SERVER_SECRET, 1, "-", 18, SERVER_HEADER + SERVER_FRAMES, SERVER_PACKET),
        ("A.5", "chacha20poly1305", CHACHA_SECRET, 654360564, 654360563, 1, "4200bff401", CHACHA_PACKET),
    ]
    for name, cipher, secret, pn, largest, offset, plain, packet in packets:
        common = (cipher, "sha256", secret, "-")
        yield f"{name} seal", ("quic-seal", *common, pn, offset, plain), packet
        yield f"{name} open", ("quic-open", *common, largest, offset, packet), plain
        yield f"{name} open, a byte short", ("quic-open", *common, largest, offset, packet[:-2]), "no"
    yield from multipath()
    yield from key_phase()
    yield from lengths()
    yield from resumption()
    yield from early_data()
    yield from tickets()
