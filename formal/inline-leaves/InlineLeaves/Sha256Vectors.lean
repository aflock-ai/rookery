/-
  InlineLeaves.Sha256Vectors: the executable SHA-256 against digests it did
  not produce.

  * FIPS 180-4 / NIST examples: the empty message, "abc", and the 448-bit
    two-block message.
  * Padding boundaries: `n` bytes of 0x61 for n = 1, 55, 56, 57, 63, 64, 65,
    119, 120, 128 (the one-block limit is 55, the padding spills to a second
    block at 56, and 64 and 119/120 are the block edges). The expected digests
    were computed with macOS `shasum -a 256`, an independent implementation.

  `#guard` fails the build when a digest differs. The empty message and "abc"
  are also decided by the kernel, so the function the witnesses run is the
  function checked here.
-/
import InlineLeaves.Sha256
import InlineLeaves.Hex

namespace InlineLeaves
open Sha256

def aN (n : Nat) : List UInt8 := List.replicate n 0x61

#guard hexLower (sha256 []) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#guard hexLower (sha256 "abc".toUTF8.toList) ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#guard hexLower (sha256 "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".toUTF8.toList) ==
  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
#guard hexLower (sha256 (aN 1)) == "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
#guard hexLower (sha256 (aN 55)) == "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
#guard hexLower (sha256 (aN 56)) == "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
#guard hexLower (sha256 (aN 57)) == "f13b2d724659eb3bf47f2dd6af1accc87b81f09f59f2b75e5c0bed6589dfe8c6"
#guard hexLower (sha256 (aN 63)) == "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
#guard hexLower (sha256 (aN 64)) == "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
#guard hexLower (sha256 (aN 65)) == "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
#guard hexLower (sha256 (aN 119)) == "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"
#guard hexLower (sha256 (aN 120)) == "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"
#guard hexLower (sha256 (aN 128)) == "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e"

/-- The empty-message example, decided by the kernel. -/
theorem sha256_empty_nist :
    sha256 [] = [0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
      0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78,
      0x52, 0xb8, 0x55] := by decide +kernel

/-- The "abc" example, decided by the kernel. -/
theorem sha256_abc_nist :
    sha256 [0x61, 0x62, 0x63] = [0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
      0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
      0xff, 0x61, 0xf2, 0x00, 0x15, 0xad] := by decide +kernel

end InlineLeaves
