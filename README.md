# zknox-libc

Portable C library of zero-knowledge cryptographic primitives, designed
to be embedded on hardware wallets (Ledger, Trezor) and to run on
desktop hosts for testing.

## Features

* **BLS12-381**: full pairing (Miller loop + final exp), G1/G2 arithmetic,
  Fp/Fp2/Fp4/Fp6/Fp12 tower
* **Groth16** verifier
* **PLONK** verifier (optional)
* **Poseidon** hash with circom-compatible constants
* **BLAKE-512**
* **Keccak-256**
* **BabyJubjub** and **Bandersnatch** twisted-Edwards curves, each hashed
  with the Poseidon instance of its base field (254/6/8/60 over BN254,
  255/6/8/60 over the BLS12-381 scalar field)
* **EdDSA-Poseidon** signing
* **FROST** threshold signatures + VSS
* **MPT** (Merkle Patricia Trie) helpers for Ethereum-style clear-signing

## Backends

The library compiles for two big-number backends. A build defines exactly
one of them, and `zkn_bn.h` stops with an error when neither is set.

| Define                     | Bignums                              | Poseidon                                  | Used by                                      |
| -------------------------- | ------------------------------------ | ----------------------------------------- | -------------------------------------------- |
| `-DZKN_BN_BACKEND_SW`      | software (`zkn_bn_sw`, `zkn_mont256`) | tables read from flash                    | host, Trezor firmware, Ledger apps           |
| `-DZKN_BN_BACKEND_LEDGER`  | Ledger SDK `cx_bn_*` syscalls        | round constants regenerated on every hash | Ledger apps that keep the bignums of the SDK |

The high-level code (`src/ecc/`, `src/bls12381/`, etc.) is **identical**
between backends. The bignum, hash and random primitives are switched.
Poseidon is one of them, and its speed depends on the backend: see the next
section before choosing.

Both backends run on Ledger devices. ZKNOX-HW-PRIVACY builds the software
backend by default, and the other one with `make BACKEND=cx`.

## Poseidon: tables, or constants regenerated on every hash

`zkn_poseidon.h` exposes one API (`zkn_poseidon_init`, `zkn_poseidon`,
`zkn_poseidon_destroy`) over two implementations. The backend chooses:

|                        | `ZKN_BN_BACKEND_SW`                                         | `ZKN_BN_BACKEND_LEDGER`                       |
| ---------------------- | ----------------------------------------------------------- | --------------------------------------------- |
| Source                 | `src/zkn_mont/zkn_poseidon_soft.c`                          | `src/hash/zkn_poseidon_constants.c`           |
| Round constants        | read from flash (`src/zkn_mont/zkn_poseidon_opt_tables.c`)  | regenerated with the Grain LFSR on every hash |
| Flash                  | one table per field and number of inputs                    | the MDS matrices                              |
| `ZKN_POSEIDON_ARITIES` | selects the tables that are linked                          | no effect                                     |

**An application built with `ZKN_BN_BACKEND_LEDGER` does not use the
tables**, whatever else it defines: the table files compile to nothing in
that build. To hash with the tables, build with `ZKN_BN_BACKEND_SW`.

What regenerating the constants costs, measured on a Nano S Plus with the
software bignums (PR #3): 709 ms for a hash of 5 inputs, against 131 ms once
the constants are read from a table. The tables of this repository take
fewer multiplications than the table of that measurement (2747 per hash
against 4002), which puts the same hash at about 91 ms. This last figure is
an estimate, not a measurement.

Whole EdDSA-Poseidon signatures measured on devices with ZKNOX-HW-PRIVACY,
one hash of 5 inputs each. The difference between the two backends covers
the bignums as well as the hash:

| Device      | `ZKN_BN_BACKEND_SW` | `ZKN_BN_BACKEND_LEDGER` |
| ----------- | ------------------- | ----------------------- |
| Nano S Plus | 0.41 s              | not measured            |
| Nano S      | 3.9 s               | 21.3 s                  |

### Using the tables in an application

1. Define `ZKN_BN_BACKEND_SW`, and not `ZKN_BN_BACKEND_LEDGER`.
2. On a Ledger device, also define `ZKN_RNG_BOLOS` (random numbers from
   `cx_rng`) and `ZKN_MONT256_ASM` (assembly multiplication of `zkn_mont256`;
   on a core without Thumb-2, such as the Nano S, the library drops the
   request and takes its Thumb-1 multiplication). On Trezor, define
   `ZKN_RNG_TREZOR`.
3. In a Ledger app, give the build the whole `src/` tree: the files of the
   other backend and the host-only files guard themselves and compile to
   nothing. In another build system, Poseidon alone links with four files:
   `src/zkn_mont/zkn_poseidon_soft.c`,
   `src/zkn_mont/zkn_poseidon_opt_tables.c`, `src/zkn_mont/zkn_mont256.c`
   and `src/bn/zkn_bn_sw.c`. Add `src/hash/zkn_poseidon.c` for
   `zkn_poseidon_hash`, which takes and returns bytes, and on ARM the two
   assembly files of the multiplication: `src/zkn_mont/zkn_mont256_arm32.S`
   (Thumb-2, used with `ZKN_MONT256_ASM`) and
   `src/zkn_mont/zkn_mont256_armv6m.S` (Thumb-1, used without a define).
   Each assembles to nothing on the other core. The lists of the other
   modules are in `make/modules.mk`.
4. Include `zkn_poseidon.h` only, and call `zkn_poseidon_init`,
   `zkn_poseidon` and `zkn_poseidon_destroy`.
5. Name the tables the application needs in its configuration header (next
   subsection), so that the others stay out of the image.

In the Makefile of a Ledger app, as ZKNOX-HW-PRIVACY does. The `DEFINES`
lines go before `include $(BOLOS_SDK)/Makefile.standard_app`, the `CFLAGS`
line after it:

```make
DEFINES += ZKN_BN_BACKEND_SW ZKN_RNG_BOLOS ZKN_MONT256_ASM
DEFINES += ZKN_CONFIG_FILE=\"my_app_config.h\"

include $(BOLOS_SDK)/Makefile.standard_app

CFLAGS  += -DZKN_BN_BACKEND_SW -DZKN_MONT256_ASM -DZKN_CONFIG_FILE=\"my_app_config.h\"
```

and in `my_app_config.h`, on the include path of the app:

```c
/* Poseidon tables linked, bit n = n inputs. */
#define ZKN_POSEIDON_ARITIES          0x2A  /* BN254: 1, 3 and 5 inputs */
#define ZKN_POSEIDON_BLS12381_ARITIES 0x20  /* BLS12-381 scalar field: 5 inputs */
```

To see which implementation an image holds:

```bash
arm-none-eabi-nm app.elf | grep -i poseidon
```

`zkn_poseidon_opt_table` and `POSEIDON_BN254_T6` are the tables.
`Poseidon_alloc_init` and `Poseidon_getNext_RC` are the implementation that
regenerates the constants.

### Choosing the tables

Two masks, one per field. Bit n is set for the hash of n inputs.

| Mask                            | Field                                 | Default | Tables with the default |
| ------------------------------- | ------------------------------------- | ------- | ----------------------- |
| `ZKN_POSEIDON_ARITIES`          | BN254 (BabyJubjub, circomlib)         | `0xFE`  | 1 to 7 inputs           |
| `ZKN_POSEIDON_BLS12381_ARITIES` | BLS12-381 scalar field (Bandersnatch) | `0x20`  | 5 inputs, the only one  |

Flash of a BN254 table:

| Inputs | 1    | 2    | 3    | 4    | 5    | 6    | 7    |
| ------ | ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| Bytes  | 2432 | 2880 | 3328 | 4000 | 4608 | 5376 | 6144 |

The BLS12-381 table takes 4608 bytes. With the defaults every table is
linked: 33376 bytes of tables.

* `zkn_poseidon_init` returns `ZKN_INVALID_PARAM` for a field and a number
  of inputs that have no table.
* With both masks at 0 no table is linked, and the software backend has no
  Poseidon at all: nothing regenerates the constants in that backend.
* The masks go in the configuration header, or on the command line
  (`-DZKN_POSEIDON_ARITIES=0x2A`). With the Makefile of this repository:
  `make ZKN_CONFIG_FILE=path/to/config.h`.

### Larger tables for fewer multiplications

The size of a table is chosen when the tables are generated, not when the
library is compiled. `tools/gen_poseidon_opt.py` writes
`src/zkn_mont/zkn_poseidon_opt_tables.{c,h}`:

```bash
python3 tools/gen_poseidon_opt.py                                    # small tables, as committed
python3 tools/gen_poseidon_opt.py --sparse BN254:5=60,BLS12381:5=60  # large tables for 5 inputs
python3 tools/gen_poseidon_opt.py --sparse max                       # large tables for every hash
```

| Hash of 5 inputs        | Table       | Multiplications per hash |
| ----------------------- | ----------- | ------------------------ |
| Small table (committed) | 4608 bytes  | 2747                     |
| Large table (`5=60`)    | 24960 bytes | 1247                     |

The number after `=` is the count of partial rounds, from the last one, that
get a matrix of their own. Any value from 0 to the number of partial rounds
is accepted. At 5 inputs each round adds 320 bytes and removes 25
multiplications, plus 1152 bytes once. The hash values do not change. After
regenerating, run `make test` and `make poseidon-diff`.

More in [STATUS.md](STATUS.md) (v0.2.7) and [DECISIONS.md](DECISIONS.md),
ADR-001, ADR-002 and ADR-004.

## Build (host SW backend)

```bash
make                            # builds build/libzknox.a + build/libzknox.so
make WITH_PLONK=0               # exclude the PLONK verifier
make help                       # show all variables
```

## Configuration

The options of a build are resolved in one header,
[src/common/zkn_config.h](src/common/zkn_config.h), included first by
`zkn_bn.h`:

* An application names its own configuration header with
  `-DZKN_CONFIG_FILE='"file.h"'` (`make ZKN_CONFIG_FILE=path`). It is included
  before the defaults and holds `#define` lines: `POSEIDON_MAX_INPUTS`,
  `ZKN_POSEIDON_ARITIES`, `ZKN_POSEIDON_BLS12381_ARITIES`,
  `ZKN_FROST_MAX_SIGNERS`, or any option below.
* `ZKN_LOW_RAM` (`make ZKN_LOW_RAM=1`) is the one switch of a port to a
  target with a few kilobytes of RAM, such as the Ledger Nano S: signing and
  the threshold paths in phases, compact BLAKE-512 and `mod_mul`, and with
  the software bignums the fixed-base table read from flash
  (`ZKN_FIXEDBASE_FLASH_TABLE`) and the blinded key scalar
  (`ZKN_FIXEDBASE_SCALAR_BLINDING`). `make ZKN_FIXEDBASE_FLASH_TABLE=0` or
  `ZKN_FIXEDBASE_SCALAR_BLINDING=0` takes one out, `=1` sets it without
  `ZKN_LOW_RAM`.
* What depends on the chip or on its SDK follows the target: on Nano S, GCM
  over the AES block syscall, the two work-arounds of the cx backend and the
  Thumb-1 multiplication.

See [DECISIONS.md](DECISIONS.md), ADR-003.

License: MIT.

## Integration

This repository is intended to be consumed as a **git submodule** by:

* ZKNOX-HW-PRIVACY, the Ledger app: software backend by default
  (`BACKEND=sw`), `cx_bn_*` backend with `BACKEND=cx`. The SDK compiles every
  source under the submodule, and the files that do not belong to a build
  guard themselves.
* `zknox-trezor-firmware`, the Trezor fork: software backend.
* Standalone tests on host x86 (this Makefile) and qemu-user ARM32 (TBD).

## Status

See `STATUS.md` for the current state of the convergence work and what
remains to be done.
