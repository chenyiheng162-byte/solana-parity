# Loader v3. Program, ProgramData and Buffer have 36, 45 and 37 bytes of metadata.
@lru_cache
def memo_elf(side):
    s = Side(side)
    v = account(s, MEMO)
    data = base64.b64decode(v['data'][0])
    if v['owner'] == str(LOADER):
        if data[:4] != u32(2):
            raise ValueError('invalid Memo Program')
        v = account(s, P.from_bytes(data[4:36]))
        data = base64.b64decode(v['data'][0])
        if v['owner'] != str(LOADER) or data[:4] != u32(3):
            raise ValueError('invalid Memo ProgramData')
        data = data[45:]
    elif v['owner'] not in ('BPFLoader1111111111111111111111111111111111', 'BPFLoader2111111111111111111111111111111111'):
        raise ValueError('unknown Memo loader ' + v['owner'])
    if not data.startswith(b'\x7fELF'):
        raise ValueError('no Memo ELF')
    return data


def loader_write(buf, authority, offset, data):
    return I(LOADER, u32(1) + u32(offset) + u64(len(data)) + data,
             [M(buf, False, True), M(authority, True, False)])


def fill_buffer(s, me, buf, data, padding):
    # Submit the entire batch before polling. Writes are disjoint, even if reordered.
    bh = s.blockhash()
    pending = []
    for offset in range(0, len(data), 960):
        ix = loader_write(buf, me.pubkey(), offset, data[offset:offset+960])
        tx = s.sign([ix], [me], blockhash=bh)
        r = rpc(s.name, 'sendTransaction', [enc(tx), {'encoding': 'base64', 'skipPreflight': True}])
        if r.get('result') != str(tx.signatures[0]):
            raise RuntimeError(f'write at {offset}: {r}')
        pending.append(r['result'])
    deadline = time.monotonic() + 45
    while pending:
        if time.monotonic() >= deadline:
            raise TimeoutError(f'{s.name} missing {len(pending)} buffer writes')
        statuses = rpc(s.name, 'getSignatureStatuses', [pending])['result']['value']
        if len(statuses) != len(pending):
            raise ValueError('short write status list')
        for status in statuses:
            if status and status['err'] is not None:
                raise RuntimeError(f'buffer write: {status}')
        pending = [sig for sig, v in zip(pending, statuses)
                   if not v or v['confirmationStatus'] not in ('confirmed', 'finalized')]
        if pending:
            time.sleep(.2)
    actual = base64.b64decode(account(s, buf)['data'][0])
    if actual != u32(1) + b'\1' + bytes(me.pubkey()) + data + bytes(padding):
        raise ValueError('buffer readback differs from the bytes written')


def loader_b58(data):
    # Inner System instructions in JSON use base58, including the leading zeroes.
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n, out = int.from_bytes(data, 'big'), ''
    while n:
        n, digit = divmod(n, 58)
        out = alphabet[digit] + out
    return '1' * (len(data) - len(data.lstrip(b'\0'))) + out


class Loader:
    def __init__(self, s, me):
        self.s, self.me, self.payer = s, me, me.pubkey()
        self.program = self.key('program')
        self.p = self.program.pubkey()
        self.pd = P.find_program_address([bytes(self.p)], LOADER)[0]
        self.buf = None
        self.deployed = None

    def key(self, role):
        return key(f'loader/{self.payer}/{role}')

    def buffer(self, data=None, tail=0):
        if self.buf is not None:
            # Two copies of Memo plus rent can exceed the initial SOL.
            sig = rpc(self.s.name, 'requestAirdrop', [str(self.payer), 600_000_000])['result']
            status = self.s.wait(sig)
            if not status or status['err'] is not None:
                raise RuntimeError(f'second buffer funding: {status}')
        b = self.key('first' if self.buf is None else 'second')
        self.buf = b.pubkey()
        self.size = len(data) if data is not None else 8
        # Fixed excess lamports make buffer refunds identical across rent schedules.
        self.funds = 600_000_000 if self.size > 1024 else 10_000_000
        init = I(LOADER, u32(0), [M(self.buf, False, True), M(self.payer, False, False)])
        setup_tx(self.s, self.s.sign([create(self.payer, self.buf, self.funds, 37+self.size, LOADER), init], [self.me, b]))
        if data is not None:
            fill_buffer(self.s, self.me, self.buf, data[:self.size-tail], tail)
        return self

    def deploy(self):
        return I(LOADER, u32(2) + u64(self.size),
                 [M(self.payer, True, True), M(self.pd, False, True), M(self.p, False, True),
                  M(self.buf, False, True), M(RENT, False, False), M(CLOCK, False, False),
                  M(SYS, False, False), M(self.payer, True, False)])

    def ready(self, live=True, bad=False, tail=0):
        self.buffer(b'not an ELF' if bad else memo_elf(self.s.name), tail)
        # Pre-create Program so even a same-transaction call references an existing account.
        ixs = [create(self.payer, self.p, 2_000_000, 36, LOADER)]
        if live:
            ixs.append(self.deploy())
        slot = setup_tx(self.s, self.s.sign(ixs, [self.me, self.program]))
        if live:
            self.deployed = slot
            wait_slot(self.s, slot + 1)
        return self

    def call(self):
        return I(self.p, b'parity', [])

    def extend(self, checked=True):
        accounts = [M(self.pd, False, True), M(self.p, False, True)]
        if checked:
            accounts.append(M(self.payer, True, False))
        return I(LOADER, u32(9 if checked else 6) + u32(10240),
                 accounts + [M(SYS, False, False), M(self.payer, True, True)])

    def upgrade(self):
        return I(LOADER, u32(3), [M(self.pd, False, True), M(self.p, False, True),
                 M(self.buf, False, True), M(self.payer, False, True), M(RENT, False, False),
                 M(CLOCK, False, False), M(self.payer, True, False)])

    def close(self, authority):
        return I(LOADER, u32(5), [M(self.pd, False, True), M(self.payer, False, True),
                 M(authority, True, False), M(self.p, False, True)])

    def closed(self):
        slot = setup_tx(self.s, self.s.sign([self.close(self.payer)], [self.me]))
        wait_slot(self.s, slot + 1)
        return self

    def observe(self, s, tx):
        result = {}
        for name, addr in [('program', self.p), ('data', self.pd), ('buffer', self.buf)]:
            v = account(s, addr, observe=True)
            if v and 'data' in v:
                data = base64.b64decode(v.pop('data')[0])
                if name == 'data' and data[:4] == u32(3) and len(data) >= 45:
                    slot = int.from_bytes(data[4:12], 'little')
                    if self.deployed is not None:
                        v['deployment'] = 'same' if slot == self.deployed else 'later' if slot > self.deployed else 'earlier'
                    data = data[:4] + data[12:]
                v['dataSha256'] = sha256(data).hexdigest()
            result[name] = v
        return result

    def finish(self, *ixs, signer=None):
        # Match only exact expected rents, fee-adjusted refunds and System CPI payloads.
        size = 45 + self.size
        rent = self.s.rent(size)
        larger = self.s.rent(size + 10240)
        extra = larger - rent
        amounts = {rent: f'<rent of {size}>', larger: f'<rent of {size+10240}>',
                   extra: '<extension rent>', extra+5000: '<extension rent + fee>',
                   rent-5000: '<close refund - fee>', self.funds-rent-5000: '<buffer - rent - fee>',
                   loader_b58(u32(0)+u64(rent)+u64(size)+bytes(LOADER)): f'<create ProgramData {size} at rent>',
                   loader_b58(u32(2)+u64(extra)): '<transfer extension rent>'}
        return self.s.sign(list(ixs), [self.me] + ([signer] if signer else [])), {'also': self.observe, 'rent': amounts}


@case
def loader_write_end(s, me):
    """Write the last 512 bytes exactly to the buffer boundary and deploy"""
    l = Loader(s, me).ready(live=False, tail=512)
    return l.finish(loader_write(l.buf, l.payer, l.size-512, memo_elf(s.name)[-512:]), l.deploy())
@case
def loader_write_short(s, me):
    """The buffer is one byte too small for the write"""
    l = Loader(s, me).buffer()
    return l.finish(loader_write(l.buf, l.payer, 5, b'abcd'))
@case
def loader_write_wrong(s, me):
    """Another signer tries to write the buffer"""
    l = Loader(s, me).buffer()
    other = l.key('writer')
    return l.finish(loader_write(l.buf, other.pubkey(), 0, b'abcd'), signer=other)
@case
def loader_bad_elf(s, me):
    """Deploy a buffer that contains no ELF"""
    l = Loader(s, me).ready(live=False, bad=True)
    return l.finish(l.deploy())
@case
def loader_call_now(s, me):
    """Deploy and invoke the new program in the same transaction"""
    l = Loader(s, me).ready(live=False)
    return l.finish(l.deploy(), l.call())
@case
def loader_call_later(s, me):
    """Invoke Memo after the deployment slot has passed"""
    l = Loader(s, me).ready()
    return l.finish(l.call())
@case
def loader_extend(s, me):
    """The upgrade authority extends ProgramData by 10 KiB"""
    l = Loader(s, me).ready()
    return l.finish(l.extend())
@case
def loader_extend_now(s, me):
    """Extend ProgramData in the very transaction that deployed it"""
    l = Loader(s, me).ready(live=False)
    return l.finish(l.deploy(), l.extend())
@case
def loader_extend_legacy(s, me):
    """Use the original unchecked ExtendProgram instruction"""
    l = Loader(s, me).ready()
    return l.finish(l.extend(checked=False))
@case
def loader_upgrade(s, me):
    """Upgrade from a second freshly written Memo buffer"""
    l = Loader(s, me).ready().buffer(memo_elf(s.name))
    return l.finish(l.upgrade())
@case
def loader_upgrade_wrong_buffer(s, me):
    """The new buffer has been handed to a different authority"""
    l = Loader(s, me).ready().buffer(memo_elf(s.name))
    change = I(LOADER, u32(4), [M(l.buf, False, True), M(l.payer, True, False), M(l.key('owner').pubkey(), False, False)])
    setup_tx(s, s.sign([change], [me]))
    return l.finish(l.upgrade())
@case
def loader_upgrade_frozen(s, me):
    """Try to upgrade after permanently removing the upgrade authority"""
    l = Loader(s, me).ready().buffer(memo_elf(s.name))
    freeze = I(LOADER, u32(4), [M(l.pd, False, True), M(l.payer, True, False)])
    setup_tx(s, s.sign([freeze], [me]))
    return l.finish(l.upgrade())
@case
def loader_close(s, me):
    """Close ProgramData and return its lamports to the payer"""
    l = Loader(s, me).ready()
    return l.finish(l.close(l.payer))
@case
def loader_close_wrong(s, me):
    """An unrelated signer tries to close ProgramData"""
    l = Loader(s, me).ready()
    other = l.key('closer')
    return l.finish(l.close(other.pubkey()), signer=other)
@case
def loader_call_closed(s, me):
    """Call a program after its ProgramData was closed"""
    l = Loader(s, me).ready().closed()
    return l.finish(l.call())
@case
def loader_redeploy(s, me):
    """Try to deploy a new buffer at the closed program's original address"""
    l = Loader(s, me).ready().closed().buffer(memo_elf(s.name))
    return l.finish(l.deploy())
