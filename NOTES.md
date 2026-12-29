# What the first run found (29 December 2026)
Agave 4.3.2 (the version Surfpool 1.12.0 reports) against Surfpool 1.12.0, 44 cases, offline. Repeated several times with the same result.
Not reported before, as far as the 1050 issues and pull requests of that day show. Each one still has to be repeated by somebody else and checked in the code of `main`.
1. `simulateTransaction` of a transaction that was already processed: Agave `err: AlreadyProcessed`, Surfpool runs it again and says `err: null`. (sent_twice)
2. Broken or doubled compute budget instructions: Agave refuses with -32602 before anything runs. Surfpool answers -32002, or with skipPreflight returns a signature that never lands. (limit_twice, budget_garbage)
3. A missing lookup table: Agave -32602, Surfpool -32002 with a nested text. (table_missing)
4. A failed preflight: Surfpool appends all logs to `error.message`. Agave keeps them in `error.data.logs`. (14 cases)
5. A transaction whose program cannot be loaded: `logMessages` and `innerInstructions` are null at Agave, [] at Surfpool. (unknown_program, not_a_program, data_limit_too_small)
6. A token balance of zero: `uiAmount` is null at Agave, 0.0 at Surfpool. (ata_create)
7. skipPreflight with a wrong signature: Agave returns the signature, Surfpool refuses. May be on purpose. (bad_signature)
No fault: other compute units and logs when the bundled programs have other versions, other rent (Surfpool has the value of mainnet), wording, SURFNETxSAFEHASH.
