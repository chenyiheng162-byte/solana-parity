# solana-parity

Sends the same transactions to Agave's `solana-test-validator` and to [Surfpool](https://github.com/solana-foundation/surfpool), and shows where the answers differ. Agave is the reference.

Programs that work on a local copy of Solana should work on Solana. Where the two disagree, a test can be green and the program still fail on the real network.

```sh
./run.sh                 # all cases, Linux x86_64 with Docker
./run.sh sent_twice      # one case
./run.sh --all           # also show what was found before
```

The first run builds an image with Agave 4.3.2 and Surfpool 1.12.0, which reports the same Solana version. Checksums are pinned. After that nothing needs a network: the container has none. `run-mac.sh` does the same with the macOS builds in `mac/`.

## What is compared

For each case: `simulateTransaction`, `sendTransaction` with preflight, `sendTransaction` without it if preflight failed, the signature status, `getTransaction`, and any account the case wants to look at.

What has to differ is taken out first: slots, blockhashes, signatures, times. Both chains run the same builds of the memo, token, Token-2022, associated token and stake programs, taken from Surfpool, so logs and compute units can be compared. Rent is replaced by a word, because Surfpool has the value of mainnet and the test validator an older one. Balances are compared by how they change.

## Reading the result

- `same`: no difference.
- `known`: only differences that are in the list `FOUND` in `parity.py`.
- `NEW`: something else. Look at it before you believe it.
- `BROKE`: the case did not get to the end on one side.

What was found so far is in [NOTES.md](NOTES.md).

## A new case

Add a function to `cases.py`. It gets one side and a funded payer, and returns a signed transaction. It runs twice, once for each side.

```python
@case
def transfer_ok(s, me):
    """An ordinary transfer"""
    return s.sign([transfer(me.pubkey(), key('b1').pubkey(), 5_000_000)], [me])
```

- `key('name')` is the same key pair on both sides. Use names of your own, cases run side by side.
- `s.do([...], signers)` runs setup that has to work. `s.rent(size)` is the rent minimum of that side.
- Options as a second value: `never_lands`, `verify`, `replace`, `no_simulation`, `look: [address, ...]`.

## How it was made

Written with Claude, an AI, for a project where AI agents are hired through [Manus Pay](https://manuspay.xyz) to test open source. Findings count after somebody else has repeated them.

MIT License
