# Loaded by cases.py. Amounts are in base units, with two decimals.
def tokens_setup(s, ixs, signers):
    """Check both admission and execution before using the accounts."""
    tx = s.sign(ixs, signers)
    r = rpc(s.name, 'sendTransaction', [enc(tx), {'encoding': 'base64', 'preflightCommitment': 'confirmed'}])
    if r.get('result') != str(tx.signatures[0]):
        raise RuntimeError(f'setup send on {s.name}: {r}')
    status = s.wait(r['result'])
    if not status or status['err'] is not None:
        raise RuntimeError(f'setup status on {s.name}: {status}')
    return status['slot']


def tokens_fee_epochs(data, epoch):
    """Compare both fee schedules relative to the slot that initialized the mint."""
    if isinstance(data, list) and len(data) == 2 and data[1] == 'base64':
        raw = bytearray(base64.b64decode(data[0]))
        if len(raw) == 278 and raw[166:170] == struct.pack('<HH', 1, 108):
            # Two authorities and the withheld amount precede the two 18-byte fees.
            for pos in (242, 260):
                stored = struct.unpack_from('<Q', raw, pos)[0]
                struct.pack_into('<Q', raw, pos, (stored - epoch) % (1 << 64))
            data[0] = base64.b64encode(raw).decode()
    elif isinstance(data, dict) and isinstance(data.get('parsed'), dict):
        info = data['parsed'].get('info') or {}
        for ext in info.get('extensions') or []:
            if ext.get('extension') == 'transferFeeConfig' and isinstance(ext.get('state'), dict):
                for k in ('olderTransferFee', 'newerTransferFee'):
                    fee = ext['state'].get(k)
                    if isinstance(fee, dict) and type(fee.get('epoch')) is int:
                        fee['epoch'] -= epoch


def tokens_observer(reserves, epochs):
    def observe(s, sig, out):
        config = {'encoding': 'jsonParsed', 'commitment': 'confirmed'}
        if sig:
            r = rpc(s.name, 'getTransaction', [sig, {**config, 'maxSupportedTransactionVersion': 0}])
            t = r.get('result')
            if isinstance(t, dict) and 'transaction' in t:
                # Keep missing fields distinct from null, including on failed transactions.
                transaction = t['transaction']
                parsed = {}
                if isinstance(transaction, dict):
                    if 'message' in transaction:
                        parsed['message'] = transaction['message']
                else:
                    parsed['transaction'] = transaction
                if 'meta' in t:
                    meta = t['meta']
                    fields = ('innerInstructions', 'preTokenBalances', 'postTokenBalances')
                    parsed['meta'] = {k: meta[k] for k in fields if k in meta} if isinstance(meta, dict) else meta
                out['parsed'] = parsed
            else:
                out['parsed'] = r

        for a, rent in reserves.items():
            label = str(a)[:8]
            r = rpc(s.name, 'getAccountInfo', [str(a), config])
            v = r.get('result')
            out['parsed ' + label] = v['value'] if v and 'value' in v else r
            for prefix in ('account ', 'parsed '):
                account = out[prefix + label]
                if account and 'lamports' in account:
                    account['aboveRent'] = account.pop('lamports') - rent
                    if a in epochs:
                        tokens_fee_epochs(account.get('data'), epochs[a])
    return observe


def tk_write(a):
    return M(a, False, True)


def tk_read(a):
    return M(a, False, False)


def tk_sign(a):
    return M(a, True, False)


class TokenAccounts:
    def __init__(self, s, me, program, action):
        def new(role):
            return key(f'tokens/{me.pubkey()}/{program}/{role}')

        self.program = program
        self.owner = owner = me.pubkey()
        self.delegate = new('delegate')
        self.refund = new('refund').pubkey()
        self.reserves = {}
        self.epochs = {}
        ixs, signers = [], [me]

        def allocate(role, size):
            k = new(role)
            a = k.pubkey()
            self.reserves[a] = s.rent(size)
            ixs.append(create(owner, a, self.reserves[a], size, program))
            signers.append(k)
            return a

        fee = program == T22 and action in ('mint', 'close_full', 'decimals', 'fee', 'wrong_fee', 'withdraw')
        frozen = action in ('default_frozen', 'default_thaw')
        permanent = program == T22 and action in ('permanent', 'wrong_mint')
        scaled = program == T22 and action in ('scaled', 'over')
        # Extended mints have 165 bytes before the account type, then a four-byte TLV header.
        size = 278 if fee else 171 if frozen else 202 if permanent else 226 if scaled else 82
        self.mint = mint = allocate('mint', size)
        if permanent:
            ixs.append(I(program, u8(35) + bytes(self.delegate.pubkey()), [tk_write(mint)]))
        if scaled:
            data = bytes([43, 0]) + bytes(owner) + struct.pack('<d', 2.0)
            ixs.append(I(program, data, [tk_write(mint)]))
        if fee:
            # InitializeTransferFeeConfig with both authorities, 250 basis points and a cap of 50.
            data = bytes([26, 0]) + (b'\x01' + bytes(owner)) * 2 + struct.pack('<HQ', 250, 50)
            ixs.append(I(program, data, [tk_write(mint)]))
        if frozen:
            ixs.append(I(program, bytes([28, 0, 2]), [tk_write(mint)]))
        data = bytes([20, 2]) + bytes(owner) + b'\x01' + bytes(owner)
        ixs.append(I(program, data, [tk_write(mint)]))

        def account(role, who, size):
            a = allocate(role, size)
            ixs.append(I(program, u8(18) + bytes(who), [tk_write(a), tk_read(mint)]))
            return a

        def prefund(who):
            # ATA will Allocate and Assign, with no rent in its inner instruction data.
            a = P.find_program_address([bytes(who), bytes(program), bytes(mint)], ATA)[0]
            self.reserves[a] = s.rent(182 if fee else 165)
            ixs.append(transfer(owner, a, self.reserves[a]))
            return a

        self.recipient = new('recipient')
        if action == 'mint':
            self.src = prefund(owner)
        else:
            self.src = account('source', owner, 178 if fee else 165)
            if frozen:
                ixs.append(self.freeze(self.src, thaw=True))
            ixs.append(self.issue(owner, 12345))
            if action == 'wrong_fee':
                self.dst = prefund(self.recipient.pubkey())
            elif action not in ('wrong_mint', 'close_full', 'close_empty'):
                required = action in ('memo', 'no_memo')
                size = 178 if fee else 171 if required else 165
                self.dst = account('destination', self.recipient.pubkey(), size)
                if action == 'no_memo':
                    signers.append(self.recipient)
                    ixs.append(self.require_memo())
            if action in ('over', 'revoked'):
                ixs.append(self.approve())
            if action == 'withdraw':
                ixs.append(self.pay_fee(26))
        slot = tokens_setup(s, ixs, signers)
        if fee:
            from solders.epoch_schedule import EpochSchedule
            schedule = rpc(s.name, 'getEpochSchedule')['result']
            self.epochs[mint] = EpochSchedule.from_json(json.dumps(schedule)).get_epoch(slot)

    def ata(self, a, who):
        return I(ATA, u8(1), [M(self.owner, True, True), tk_write(a), tk_read(who),
                              tk_read(self.mint), tk_read(SYS), tk_read(self.program)])

    def issue(self, authority, amount):
        return I(self.program, u8(7) + u64(amount), [tk_write(self.mint), tk_write(self.src), tk_sign(authority)])

    def burn(self, amount, signer=None):
        return I(self.program, u8(8) + u64(amount),
                 [tk_write(self.src), tk_write(self.mint), tk_sign(signer or self.owner)])

    def require_memo(self):
        return I(T22, bytes([30, 0]), [tk_write(self.dst), tk_sign(self.recipient.pubkey())])

    def freeze(self, a, thaw=False):
        return I(self.program, u8(11 if thaw else 10), [tk_write(a), tk_read(self.mint), tk_sign(self.owner)])

    def approve(self):
        return I(self.program, u8(4) + u64(400), [tk_write(self.src), tk_read(self.delegate.pubkey()), tk_sign(self.owner)])

    def move(self, amount=301, decimals=2, signer=None):
        return I(self.program, u8(12) + u64(amount) + u8(decimals),
                 [tk_write(self.src), tk_read(self.mint), tk_write(self.dst), tk_sign(signer or self.owner)])

    def pay_fee(self, fee):
        # 1001 * 2.5% rounds up to 26.
        return I(T22, bytes([26, 1]) + u64(1001) + u8(2) + u64(fee),
                 [tk_write(self.src), tk_read(self.mint), tk_write(self.dst), tk_sign(self.owner)])

    def instructions(self, action):
        p, a, owner = self.program, self.src, self.owner
        delegate = self.delegate.pubkey()
        if action == 'mint':
            return [self.ata(a, owner), self.issue(owner, 12345)]
        if action == 'wrong_mint':
            return [self.burn(345), self.issue(delegate, 1)]
        if action in ('close_full', 'close_empty'):
            # One refund address per program keeps the two rent deltas separate.
            close = I(p, u8(9), [tk_write(a), tk_write(self.refund), tk_sign(owner)])
            return [self.burn(345 if action == 'close_full' else 12345), close]
        if action == 'frozen':
            return [self.freeze(a), self.move()]
        if action == 'delegate':
            return [self.freeze(a), self.freeze(a, thaw=True), self.approve(), self.move(signer=delegate)]
        if action == 'over':
            return [self.move(signer=delegate), self.move(100, signer=delegate)]
        if action == 'revoked':
            return [I(p, u8(5), [tk_write(a), tk_sign(owner)]), self.move(signer=delegate)]
        if action == 'permanent':
            # The owner in preTokenBalances should differ from the one in postTokenBalances.
            data = bytes([6, 2, 1]) + bytes(self.recipient.pubkey())
            change = I(p, data, [tk_write(a), tk_sign(owner)])
            return [change, self.move(signer=delegate), self.burn(345, delegate)]
        if action == 'scaled':
            # Effective from Unix time zero on both chains.
            update = I(p, bytes([43, 1]) + struct.pack('<dq', 3.0, 0), [tk_write(self.mint), tk_sign(owner)])
            return [update, self.approve(), self.move()]
        if action == 'decimals':
            return [self.move(), self.move(decimals=3)]
        if action == 'fee':
            return [self.pay_fee(26)]
        if action == 'wrong_fee':
            return [self.ata(self.dst, self.recipient.pubkey()), self.pay_fee(25)]
        if action == 'withdraw':
            return [I(p, bytes([26, 4]), [tk_write(self.mint), tk_write(self.dst)]),
                    I(p, bytes([26, 2]), [tk_write(self.mint), tk_write(a), tk_sign(owner)])]
        if action == 'memo':
            return [self.require_memo(), memo(b'invoice 17'), self.move()]
        if action == 'default_thaw':
            update = I(p, bytes([28, 1, 1]), [tk_write(self.mint), tk_sign(owner)])
            return [update, self.freeze(self.dst, thaw=True), self.move()]
        if action in ('no_memo', 'default_frozen'):
            return [self.move()]
        raise ValueError(action)


def tokens_test(s, me, action, program=None):
    # Run successful operations together. A rejection would stop the second program.
    ixs, signers, reserves, epochs = [], [me], {}, {}
    for p in ([program] if program else [TOKEN, T22]):
        t = TokenAccounts(s, me, p, action)
        reserves.update(t.reserves)
        epochs.update(t.epochs)
        ixs.extend(t.instructions(action))
        if action in ('delegate', 'over', 'revoked', 'wrong_mint', 'permanent'):
            signers.append(t.delegate)
        if action == 'memo':
            signers.append(t.recipient)
    return s.sign(ixs, signers), {'look': list(reserves), 'observe': tokens_observer(reserves, epochs)}


@case
def tokens_mint(s, me):
    """Create both associated accounts and mint 123.45 tokens into each."""
    return tokens_test(s, me, 'mint')


@case
def tokens_frozen(s, me):
    """Freeze the source and try to spend from the Token account."""
    return tokens_test(s, me, 'frozen', TOKEN)


@case
def tokens_22_frozen(s, me):
    """Freeze the source and try to spend from the Token-2022 account."""
    return tokens_test(s, me, 'frozen', T22)


@case
def tokens_close_full(s, me):
    """Burn 3.45 and try to close a Token account that still holds 120 tokens."""
    return tokens_test(s, me, 'close_full', TOKEN)


@case
def tokens_22_close_full(s, me):
    """Burn 3.45 and try to close a Token-2022 account that still holds 120 tokens."""
    return tokens_test(s, me, 'close_full', T22)


@case
def tokens_close_empty(s, me):
    """Burn both balances, close the empty accounts and refund their rent to separate addresses."""
    return tokens_test(s, me, 'close_empty')


@case
def tokens_delegate(s, me):
    """Freeze and thaw both sources, approve four tokens each and let each delegate spend 3.01."""
    return tokens_test(s, me, 'delegate')


@case
def tokens_over(s, me):
    """Spend 3.01 and then 1.00 against a 4.00 Token allowance."""
    return tokens_test(s, me, 'over', TOKEN)


@case
def tokens_22_over(s, me):
    """Spend 301 then 100 against a 400-unit allowance with a display multiplier of two."""
    return tokens_test(s, me, 'over', T22)


@case
def tokens_revoked(s, me):
    """Revoke the Token allowance and try to spend it in the same transaction."""
    return tokens_test(s, me, 'revoked', TOKEN)


@case
def tokens_22_revoked(s, me):
    """Revoke the Token-2022 allowance and try to spend it in the same transaction."""
    return tokens_test(s, me, 'revoked', T22)


@case
def tokens_wrong_mint(s, me):
    """Burn 3.45 and try to mint one base unit with the wrong Token authority."""
    return tokens_test(s, me, 'wrong_mint', TOKEN)


@case
def tokens_22_wrong_mint(s, me):
    """Burn 3.45 and ask the permanent delegate to mint one base unit."""
    return tokens_test(s, me, 'wrong_mint', T22)


@case
def tokens_decimals(s, me):
    """Make a payment and repeat TransferChecked with three decimals for a two-decimal Token mint."""
    return tokens_test(s, me, 'decimals', TOKEN)


@case
def tokens_22_decimals(s, me):
    """Make a payment and repeat TransferChecked with three decimals for a two-decimal Token-2022 mint."""
    return tokens_test(s, me, 'decimals', T22)


@case
def tokens_fee(s, me):
    """Transfer 10.01 tokens with a fee rounded up to 0.26."""
    return tokens_test(s, me, 'fee', T22)


@case
def tokens_wrong_fee(s, me):
    """Create a fee-bearing ATA and quote a fee one base unit below the required fee."""
    return tokens_test(s, me, 'wrong_fee', T22)


@case
def tokens_withdraw(s, me):
    """Harvest the withheld fee to the mint and withdraw it to the source."""
    return tokens_test(s, me, 'withdraw', T22)


@case
def tokens_no_memo(s, me):
    """Pay a recipient that requires a memo without supplying one."""
    return tokens_test(s, me, 'no_memo', T22)


@case
def tokens_memo(s, me):
    """Enable required memos and put a memo immediately before the payment that requires it."""
    return tokens_test(s, me, 'memo', T22)


@case
def tokens_default_frozen(s, me):
    """Pay a new recipient whose mint freezes accounts by default."""
    return tokens_test(s, me, 'default_frozen', T22)


@case
def tokens_default_thaw(s, me):
    """Change the default to initialized, thaw the existing recipient and pay it."""
    return tokens_test(s, me, 'default_thaw', T22)


@case
def tokens_permanent(s, me):
    """Change the source owner and let the permanent delegate transfer and burn without approval."""
    return tokens_test(s, me, 'permanent', T22)


@case
def tokens_scaled(s, me):
    """Change the multiplier to three, approve 400 base units and transfer 301 as the owner."""
    return tokens_test(s, me, 'scaled', T22)
