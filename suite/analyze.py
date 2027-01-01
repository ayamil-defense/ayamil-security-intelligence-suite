"""Bounded, structured, redacted evidence checks; no filesystem or network I/O."""
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import re
from datetime import date, datetime, timezone
from email import policy
from email.parser import HeaderParser
from urllib.parse import urlsplit
import unicodedata
from collections import Counter

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448

MAX_TEXT = 32768
HEX = re.compile(r'^[0-9a-fA-F]{64}$')
LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$', re.I)

class InputError(ValueError):
    """Static safe error; no input values in messages."""


def need(condition, message):
    if not condition:
        raise InputError(message)


def text(value, limit=MAX_TEXT):
    need(isinstance(value, str) and len(value)<=limit, 'Invalid or oversized text input.')
    return value


def domain(value):
    value=text(value,254).strip().lower()
    if value.endswith('.'): value=value[:-1]
    need(value and not any(c.isspace() or ord(c)<32 for c in value), 'Enter one domain name.')
    try:
        name=value.encode('idna').decode('ascii')
    except UnicodeError:
        raise InputError('Domain name is not valid IDNA.') from None
    labels=name.split('.')
    need(len(labels)>=2 and len(name)<=253 and all(LABEL.fullmatch(k) for k in labels) and not labels[-1].isdigit(), 'Enter a DNS domain, not a URL or address.')
    return name


def inside(name, scope):
    return name == scope or name.endswith('.'+scope)


def mapping(value, allowed, required=()):
    need(type(value) is dict and set(value)<=set(allowed) and set(required)<=set(value), 'Invalid evidence object or unsupported fields.')
    return value


def string_list(value, max_count=20, limit=4096):
    need(type(value) is list and len(value)<=max_count, 'Evidence list exceeds permitted size or is not an array.')
    return [text(v,limit) for v in value]


def iso_date(value):
    try:
        return date.fromisoformat(text(value,10))
    except (ValueError, InputError):
        raise InputError('Use an ISO date YYYY-MM-DD.') from None


def integer(value, low, high):
    need(type(value) is int and low<=value<=high, 'Invalid or out-of-range count.')
    return value


def triage(code, level, label, rationale):
    return {'code':code,'level':level,'label':label,'rationale':rationale}


def report(module, facts, checks, limitation, detail=None):
    counts={level:sum(c['level']==level for c in checks) for level in ('observed','review','attention','unknown')}
    output={'schema_version':1,'module':module,'facts':facts,'checks':checks,'counts':counts,'limitations':limitation}
    return {'report':output,'local_detail':detail or {}}


def parse_snapshot(raw, scope):
    snap=mapping(raw, {'domain','captured_on','dns','rdap','hosting'}, {'domain','captured_on','dns'})
    need(domain(snap['domain'])==scope, 'Snapshot domain must match the authorized scope.')
    captured=iso_date(snap['captured_on']); need(captured<=date.today(), 'Capture date is in the future.')
    dns=mapping(snap['dns'], {'mx_count','caa_count','dnssec_validated','spf','dmarc','dkim'})
    counts={k:integer(dns[k],0,100) if k in dns else None for k in ('mx_count','caa_count')}
    valid=dns.get('dnssec_validated'); need(valid is None or type(valid) is bool,'DNSSEC evidence must be true, false or null.')
    spf=string_list(dns.get('spf',[])); dmarc=string_list(dns.get('dmarc',[])); dkim=string_list(dns.get('dkim',[]),20,4096)
    rdap=mapping(snap.get('rdap',{}),{'registered_on','expires_on','statuses'})
    if 'registered_on' in rdap:
        reg=iso_date(rdap['registered_on']); need(reg<=captured,'Registration date cannot follow the capture date.')
    if 'expires_on' in rdap:
        exp=iso_date(rdap['expires_on']); need('registered_on' not in rdap or exp>=reg,'Expiration cannot precede registration.')
    statuses=string_list(rdap.get('statuses',[]),20,80)
    hosting=mapping(snap.get('hosting',{}), {'ip','asn','registry','country_code'})
    kind=None
    if 'ip' in hosting:
        try: ip=ipaddress.ip_address(text(hosting['ip'],64))
        except ValueError: raise InputError('Imported hosting IP syntax is invalid.') from None
        kind='public-address syntax' if ip.is_global else 'non-global-address syntax'
    if 'asn' in hosting: integer(hosting['asn'],1,4294967295)
    if 'registry' in hosting: need(hosting['registry'] in ('ARIN','RIPE NCC','APNIC','LACNIC','AFRINIC','unknown'),'Unsupported registry label.')
    if 'country_code' in hosting: need(re.fullmatch('[A-Z]{2}',text(hosting['country_code'],2)) is not None,'Use a two-letter country code.')
    return snap, dns, captured, counts, valid, spf, dmarc, dkim, rdap, statuses, hosting, kind


def domain_snapshot(raw, scope):
    _,dns,captured,c,valid,spf,dmarc,dkim,rdap,statuses,hosting,kind=parse_snapshot(raw,scope)
    age=(date.today()-captured).days
    checks=[triage('capture-age','review' if age>30 else 'observed','Evidence age','Imported capture is older than 30 days; verify the source before acting.' if age>30 else 'The declared capture date is within 30 days. Provenance is not authenticated.')]
    for k,label in [('mx_count','MX record count'),('caa_count','CAA record count')]:
        n=c[k]; checks.append(triage(k,'unknown' if n is None else 'observed' if n else 'review',label,'Not supplied.' if n is None else 'Imported count is nonzero.' if n else 'Imported count is zero; absence is not a vulnerability by itself.'))
    checks.append(triage('dnssec','observed' if valid is True else 'unknown','DNSSEC validation evidence','The imported snapshot asserts resolver validation; this suite has not validated the chain.' if valid is True else 'No affirmative DNSSEC validation evidence; unsigned and unavailable data are not distinguished.'))
    expiry=None
    if 'expires_on' in rdap:
        expiry=(iso_date(rdap['expires_on'])-date.today()).days
        checks.append(triage('registration-expiry','attention' if expiry<0 else 'review' if expiry<=30 else 'observed','Declared domain expiration','Expired according to imported date.' if expiry<0 else 'Expiration within 30 days; confirm with registrar.' if expiry<=30 else 'Declared expiration is more than 30 days away.'))
    else: checks.append(triage('registration-expiry','unknown','Declared domain expiration','No date supplied.'))
    checks.append(triage('hosting','observed' if hosting else 'unknown','Hosting metadata','User-provided address/registry metadata parsed; no location, ownership or network access verified.' if hosting else 'No hosting metadata supplied.'))
    return report('domain',{'capture_age_days':age,'mx_count':c['mx_count'],'caa_count':c['caa_count'],'rdap_status_count':len(statuses) if 'statuses' in rdap else None,'days_to_declared_expiry':expiry,'hosting_evidence_present':bool(hosting),'hosting_address_class':kind}, checks,'Imported DNS/RDAP/hosting counts are not a live lookup, ownership proof or vulnerability scan.')


def tags(value):
    parts=[s.strip() for s in text(value,4096).split(';') if s.strip()]
    result={}
    for s in parts:
        if '=' not in s: return None
        k,v=s.split('=',1); k=k.strip().lower()
        if not re.fullmatch('[a-z][a-z0-9]*',k) or k in result: return None
        result[k]=v.strip()
    return result


def spf_check(records):
    if not records: return triage('spf','unknown','SPF policy','No SPF record supplied.')
    if len(records)!=1: return triage('spf','attention','SPF policy','Multiple SPF declarations supplied; confirm DNS configuration.')
    fields=records[0].split();
    if not fields or fields[0].lower()!='v=spf1': return triage('spf','review','SPF policy','Record does not begin with the SPF version marker.')
    all_terms=[x.lower() for x in fields[1:] if re.fullmatch(r'[+~?\-]?all',x,re.I)]
    if len(all_terms)!=1: return triage('spf','review','SPF policy','No single terminal all mechanism; includes and redirects are not evaluated.')
    final=all_terms[0]
    if fields[-1].lower()!=final: return triage('spf','review','SPF policy','All mechanism is not terminal; review unreachable terms and modifiers.')
    if final in ('all','+all'): return triage('spf','attention','SPF policy','An unrestricted all mechanism is declared.')
    return triage('spf','observed' if final=='-all' else 'review','SPF policy','Fail qualifier declared; DNS lookup limits and includes are not evaluated.' if final=='-all' else 'Non-enforcing all qualifier declared; assess intended transition.')


def dmarc_check(records):
    if not records: return triage('dmarc','unknown','DMARC policy','No DMARC record supplied.')
    if len(records)!=1: return triage('dmarc','attention','DMARC policy','Multiple DMARC declarations supplied.')
    record=tags(records[0]); p=record.get('p','').lower() if record else ''
    if not record or next(iter(record),'')!='v' or record.get('v','').upper()!='DMARC1' or p not in ('none','quarantine','reject'):
        return triage('dmarc','review','DMARC policy','Missing or invalid required version/policy tags or duplicate tags.')
    pct=record.get('pct','100');
    if not re.fullmatch(r'\d{1,3}',pct) or not 0<=int(pct)<=100: return triage('dmarc','review','DMARC policy','Percentage declaration is malformed.')
    level='observed' if p in ('quarantine','reject') and int(pct)==100 else 'review'
    return triage('dmarc',level,'DMARC policy',f'{p} policy with {int(pct)}% declared coverage. Alignment and delivery behavior are not evaluated.')


def inspect_dkim(records):
    if not records: return triage('dkim','unknown','DKIM key evidence','No user-supplied DKIM record. Selector discovery is not performed.')
    bad=0; small=0; valid=0
    for s in records:
        r=tags(s)
        if not r or r.get('v','DKIM1').upper()!='DKIM1' or not r.get('p'): bad+=1;continue
        try:
            raw=base64.b64decode(''.join(r['p'].split()),validate=True)
            k=r.get('k','rsa').lower()
            if k=='rsa':
                key=serialization.load_der_public_key(raw)
                if not isinstance(key,rsa.RSAPublicKey): raise ValueError
                if key.key_size<2048: small+=1
            elif k=='ed25519': ed25519.Ed25519PublicKey.from_public_bytes(raw)
            else: raise ValueError
            valid+=1
        except (ValueError,TypeError,binascii.Error): bad+=1
    return triage('dkim','review' if bad or small else 'observed','DKIM key evidence',f'{valid} syntactically parsed keys; {bad} invalid/revoked/unsupported; {small} RSA keys below 2048 bits. No selector lookup or message signature verification.')


def email_dns(raw,scope):
    _,dns,captured,_,_,spf,dmarc,dkim,*_=parse_snapshot(raw,scope)
    checks=[spf_check(spf),dmarc_check(dmarc),inspect_dkim(dkim)]
    records={'spf':spf,'dmarc':dmarc,'dkim':dkim}
    for check in checks:
        code=check['code']
        if code not in dns:
            check['rationale']='No declaration list was supplied; evidence is unavailable.'
        elif not records[code]:
            check['rationale']='The imported declaration list was explicitly empty; actual DNS absence is not verified.'
    facts={f'{key}_record_count':len(value) if key in dns else None for key,value in records.items()}
    facts['capture_age_days']=(date.today()-captured).days
    return report('email_dns',facts,checks,'Only supplied policy records are examined; null count means unavailable, zero means an explicitly empty imported list. SPF expansion, DNS authenticity, DKIM signatures and DMARC alignment are not verified.')



# Fixed schema only. No arbitrary field names, evidence paths or external lookup.
DRIFT_FIELDS = (
    ('dns', 'mx_count', 'MX count'),
    ('dns', 'caa_count', 'CAA count'),
    ('dns', 'dnssec_validated', 'DNSSEC validation declaration'),
    ('dns', 'spf', 'SPF declarations'),
    ('dns', 'dmarc', 'DMARC declarations'),
    ('dns', 'dkim', 'DKIM public-record declarations'),
    ('rdap', 'registered_on', 'Declared registration date'),
    ('rdap', 'expires_on', 'Declared expiration date'),
    ('rdap', 'statuses', 'Registration status declarations'),
    ('hosting', 'ip', 'Supplied hosting address'),
    ('hosting', 'asn', 'Supplied hosting ASN'),
    ('hosting', 'registry', 'Supplied registry label'),
    ('hosting', 'country_code', 'Supplied country-code declaration'),
)


def snapshot_drift(raw, scope):
    """Compare two bounded manual snapshots without exporting their values.

    Missing evidence is not equivalent to an explicit empty list or zero count.
    A changed declaration merits human review, not a vulnerability verdict.
    """
    raw = mapping(raw, {'baseline', 'candidate'}, {'baseline', 'candidate'})
    before, _, first_date, *_ = parse_snapshot(raw['baseline'], scope)
    after, _, second_date, *_ = parse_snapshot(raw['candidate'], scope)
    need(second_date >= first_date, 'Candidate capture cannot precede the baseline.')
    missing = object()

    def declared(snap, group, field):
        value = snap.get(group, {}).get(field, missing)
        # Null DNSSEC evidence means unavailable, not a false assertion.
        if value is missing or value is None:
            return missing
        if isinstance(value, list):
            # Compare multisets, retaining duplicate-record evidence while
            # ignoring presentation order. Do not interpret policy semantics.
            return Counter(value)
        if group == 'rdap' and field in ('registered_on', 'expires_on'):
            return iso_date(value)
        if group == 'hosting' and field == 'ip':
            return ipaddress.ip_address(value)
        return value

    counts = {name: 0 for name in ('changed', 'unchanged', 'coverage_gained',
                                   'coverage_lost', 'unavailable_both')}
    changed_groups = {group: 0 for group in ('dns', 'rdap', 'hosting')}
    checks = []
    for group, field, label in DRIFT_FIELDS:
        a = declared(before, group, field)
        b = declared(after, group, field)
        if a is missing and b is missing:
            state, level, why = 'unavailable_both', 'unknown', 'Not supplied in either snapshot. No comparison is possible.'
        elif a is missing:
            state, level, why = 'coverage_gained', 'observed', 'Evidence supplied only in candidate. No baseline value to compare.'
        elif b is missing:
            state, level, why = 'coverage_lost', 'unknown', 'Evidence absent in candidate. This is a coverage gap, not proof of removal.'
        elif a == b:
            state, level, why = 'unchanged', 'observed', 'Supplied declarations match under the documented comparison rules.'
        else:
            state, level, why = 'changed', 'review', 'Supplied declarations differ. Review the original authorized evidence and intended change.'
            changed_groups[group] += 1
        counts[state] += 1
        checks.append(triage(f'drift-{group}-{field}', level, label, why))

    facts = {
        'capture_gap_days': (second_date - first_date).days,
        'baseline_age_days': (date.today() - first_date).days,
        'candidate_age_days': (date.today() - second_date).days,
        'fixed_fields': len(DRIFT_FIELDS),
        'comparable_fields': counts['changed'] + counts['unchanged'],
        **counts,
        **{f'{group}_changed_fields': count for group, count in changed_groups.items()},
    }
    return report('snapshot_drift', facts, checks,
                  'Compares two imported, same-scope declarations only. Missing or null evidence is not an observed removal; explicit empty lists and zero counts are supplied evidence. Record lists are unordered exact multisets (duplicates retained), dates and IP syntax are canonicalized. Same-day capture order and source provenance are not verified. Changes are review cues, not confirmed security regressions, operational changes or vulnerability findings. No raw values, dates, records, domain, address or network data are exported.')

def header_input(raw):
    raw=text(raw); need(raw and '\x00' not in raw and all(ord(c)>=32 or c in '\r\n\t' for c in raw),'Invalid header text.')
    lines=raw.replace('\r\n','\n').split('\n'); need(len(lines)<=256 and all(len(x)<=8192 for x in lines),'Too many or oversized header lines.')
    raw='\n'.join(lines).strip('\n')
    need('\n\n' not in raw,'Supply header block only, without a body.')
    return raw


def message_headers(raw,scope):
    data=header_input(raw)
    msg=HeaderParser(policy=policy.default).parsestr(data)
    need(not msg.defects,'Malformed message header block.')
    froms=msg.get_all('From',[]); replies=msg.get_all('Reply-To',[]); claimed=msg.get_all('Authentication-Results',[])
    def addr_scope(values):
        if len(values)!=1: return None
        try:
            addr=values[0].addresses
            if len(addr)!=1 or not addr[0].domain: return None
            return inside(domain(addr[0].domain),scope)
        except (AttributeError,InputError,ValueError): return None
    f=addr_scope(froms); r=addr_scope(replies)
    checks=[triage('from','observed' if f is True else 'review','From domain scope','From domain is within declared scope.' if f else 'From domain does not match the declared scope, or could not be parsed.')]
    checks.append(triage('reply-to','unknown' if not replies else 'observed' if r is True else 'review','Reply-To scope','Not supplied.' if not replies else 'Reply-To is within declared scope.' if r else 'Reply-To could differ from the authorized domain; review expected handling.'))
    facts={'received_header_count':len(msg.get_all('Received',[])),'auth_results_header_count':len(claimed),'from_scope_match':f,'reply_to_scope_match':r}
    for method in ('spf','dkim','dmarc'):
        vals=set()
        for v in claimed:
            vals.update(re.findall(r'(?:^|[;\s])'+method+r'\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)(?=[;\s]|$)',str(v),re.I))
        vals={v.lower() for v in vals}; facts[method+'_claimed_result']='mixed' if len(vals)>1 else next(iter(vals),'not present')
        checks.append(triage(method+'-header','review' if vals and vals!={'pass'} else 'unknown',method.upper()+' header assertion','Authentication-Results assertions are not independently authenticated or signature-verified.'))
    return report('headers',facts,checks,'Pasted message headers may be forged. No email addresses, hop IPs, body, identities or raw header values are returned; no message delivery evaluation.')


def url_analysis(raw,scope):
    v=text(raw,4096); need(v and not any(c.isspace() or ord(c)<32 or c=='\\' for c in v),'URL contains whitespace, control characters or ambiguous separators.')
    try:
        u=urlsplit(v); host=u.hostname; port=u.port
    except ValueError: raise InputError('Invalid URL authority or port.') from None
    need(u.scheme.lower() in ('http','https') and bool(host) and bool(u.netloc),'Enter one complete HTTP(S) URL string.')
    need('%' not in host,'Encoded authority is ambiguous; review manually.')
    ip=False
    try: ipaddress.ip_address(host); ip=True; canonical=None
    except ValueError:
        try: canonical=domain(host)
        except InputError: canonical=None
    unicode_host=any(ord(c)>127 for c in host)
    punycode=bool(canonical and any(x.startswith('xn--') for x in canonical.split('.')))
    def mixed_label(label):
        try: label=label.encode('ascii').decode('idna') if label.startswith('xn--') else label
        except UnicodeError: return False
        scripts={('LATIN' if c.isascii() else unicodedata.name(c,'').split(' ')[0]) for c in label if c.isalpha()}
        return len(scripts)>1
    mixed_scripts=any(mixed_label(label) for label in host.split('.'))
    matches=bool(canonical and inside(canonical,scope))
    userinfo=u.username is not None or u.password is not None
    checks=[triage('protocol','observed' if u.scheme.lower()=='https' else 'review','Transport scheme','HTTPS string; connection and certificate are not tested.' if u.scheme.lower()=='https' else 'HTTP scheme permits plaintext transport.')]
    checks.append(triage('host-scope','observed' if matches else 'review','Host scope match','Host is within authorized domain.' if matches else 'Host appears outside the authorized domain or is not a conventional domain. This is not proof of phishing.'))
    checks.append(triage('authority','review' if userinfo or ip or canonical is None else 'observed','Authority structure','Userinfo, address literal or ambiguous hostname present.' if userinfo or ip or canonical is None else 'Conventional DNS hostname syntax.'))
    checks.append(triage('idna','review' if unicode_host or punycode or mixed_scripts else 'observed','Lookalike indicators','Internationalized or mixed-script hostname indicators; legitimate IDNs also exist.' if unicode_host or punycode or mixed_scripts else 'No internationalized hostname indicator in this string.'))
    checks.append(triage('port','review' if port and port not in (80,443) else 'observed','Port declaration','Nonstandard explicit port.' if port and port not in (80,443) else 'Default/common port or no explicit port.'))
    return report('url',{'scheme':u.scheme.lower(),'host_scope_match':matches,'literal_ip':ip,'userinfo_present':userinfo,'idna_indicator':punycode or unicode_host,'mixed_script_indicator':mixed_scripts,'explicit_port':port is not None,'query_present':bool(u.query),'fragment_present':bool(u.fragment)},checks,'String heuristics only. No fetch, redirect, DNS, reputation, network probe, external lookup or safety verdict; path, URL, host and query values are omitted.')


def cert_metadata(raw,scope):
    raw=text(raw,65536).strip()
    need(re.fullmatch(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+\s*-----END CERTIFICATE-----',raw) is not None,'Supply exactly one public X.509 PEM certificate, never a private key.')
    try:
        cert=x509.load_pem_x509_certificate(raw.encode('ascii')); key=cert.public_key()
        start=cert.not_valid_before_utc; end=cert.not_valid_after_utc
    except (ValueError,TypeError): raise InputError('Certificate could not be parsed.') from None
    now=datetime.now(timezone.utc); days=(end-now).days
    def matches(value):
        try:
            if value.startswith('*.'):
                suffix=domain(value[2:]); return scope.endswith('.'+suffix) and len(scope.split('.'))==len(suffix.split('.'))+1
            return domain(value)==scope
        except InputError: return False
    try: sans=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound: sans=[]
    match=any(matches(v) for v in sans)
    key_type='RSA' if isinstance(key,rsa.RSAPublicKey) else 'EC' if isinstance(key,ec.EllipticCurvePublicKey) else 'Ed25519' if isinstance(key,ed25519.Ed25519PublicKey) else 'Ed448' if isinstance(key,ed448.Ed448PublicKey) else 'other'
    key_size=getattr(key,'key_size',None)
    checks=[triage('validity','attention' if not start<=now<=end else 'review' if days<=30 else 'observed','Certificate date window','Current clock outside certificate date window.' if not start<=now<=end else 'Certificate expires within 30 days.' if days<=30 else 'Current clock within declared certificate validity window.'),triage('san','observed' if match else 'review','DNS SAN scope','A DNS SAN matches this domain, including a single-label wildcard if present.' if match else 'No matching DNS SAN. Common-name fallback is not used.'),triage('key','review' if key_type=='other' or (key_type=='RSA' and key_size<2048) else 'observed','Public-key metadata','Review unsupported/short key.' if key_type=='other' or (key_type=='RSA' and key_size<2048) else 'Recognized public-key metadata; strength is not certified.')]
    return report('tls',{'days_to_expiry':days,'dns_san_count':len(sans),'dns_san_scope_match':match,'key_type':key_type,'key_bits':key_size},checks,'Certificate parsed locally; no endpoint, chain-of-trust, revocation, signature validation or handshake is evaluated.',{'certificate_sha256':cert.fingerprint(hashes.SHA256()).hex()})


def http_headers(raw):
    data=header_input(raw); lines=data.split('\n')
    if re.match(r'^HTTP/\d(?:\.\d)?\s+\d{3}(?:\s|$)',lines[0]): lines=lines[1:]
    values={}
    for line in lines:
        need(':' in line and not line.startswith((' ','\t')),'Malformed HTTP header line.')
        k,v=line.split(':',1); need(re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",k) is not None,'Malformed HTTP header name.')
        values.setdefault(k.lower(),[]).append(v.strip())
    checks=[]
    def check(k,label,good,description):
        v=values.get(k,[]); checks.append(triage(k,'unknown' if not v else 'observed' if len(v)==1 and good(v[0]) else 'review',label,'Not supplied in pasted snapshot.' if not v else description))
    check('strict-transport-security','HSTS declaration',lambda v:bool(re.search(r'(?:^|;)\s*max-age\s*=\s*[1-9][0-9]*(?:\s*;|\s*$)',v,re.I)),'Inspect policy duration and intended HTTPS scope; actual transport not tested.')
    check('content-security-policy','CSP declaration',lambda v: bool(v) and 'unsafe-inline' not in v.lower() and 'unsafe-eval' not in v.lower(),'Presence and basic directive cues only; no full CSP enforcement test.')
    check('x-content-type-options','Content-type declaration',lambda v:v.lower()=='nosniff','Check whether nosniff is declared.')
    csp=values.get('content-security-policy',[])
    frame=any(re.search(r'(?:^|;)\s*frame-ancestors\s+[^;]+',v,re.I) for v in csp)
    xfo=values.get('x-frame-options',[])
    checks.append(triage('frame','observed' if frame or (len(xfo)==1 and xfo[0].upper() in ('DENY','SAMEORIGIN')) else 'unknown','Framing policy','A framing restriction directive is present; verify semantics and runtime enforcement.' if frame or xfo else 'No framing policy supplied.'))
    check('referrer-policy','Referrer policy',lambda v:v.lower() in ('no-referrer','same-origin','strict-origin','strict-origin-when-cross-origin'),'Review chosen referrer disclosure behavior.')
    check('permissions-policy','Permissions policy',lambda v:bool(v.strip()),'Policy declaration only; feature behavior not evaluated.')
    cookies=values.get('set-cookie',[]); no_secure=sum(not re.search(r'(?:^|;)\s*secure(?:;|\s*$)',v,re.I) for v in cookies); no_httponly=sum(not re.search(r'(?:^|;)\s*httponly(?:;|\s*$)',v,re.I) for v in cookies)
    checks.append(triage('cookie-flags','unknown' if not cookies else 'review' if no_secure or no_httponly else 'observed','Cookie declaration flags','Cookie values and names omitted; missing flags may be intentional, depending on cookie purpose.'))
    return report('http_headers',{'header_field_count':len(values),'cookie_count':len(cookies),'cookies_without_secure':no_secure,'cookies_without_httponly':no_httponly},checks,'Pasted response headers only. No server request, browser behavior, authentication or security guarantee; header, cookie and token values never returned.')


def verify_hash(raw,expected):
    need(isinstance(raw,str) and len(raw)<=1398104,'File exceeds the 1 MiB limit.')
    need(isinstance(expected,str) and HEX.fullmatch(expected) is not None,'Expected SHA-256 must contain 64 hexadecimal characters.')
    try: data=base64.b64decode(raw,validate=True)
    except (ValueError,binascii.Error): raise InputError('Invalid binary encoding.') from None
    need(len(data)<=1048576,'File exceeds the 1 MiB limit.')
    actual=hashlib.sha256(data).hexdigest(); match=hmac.compare_digest(actual,expected.lower())
    return report('hash',{'byte_count':len(data),'digest_match':match},[triage('sha256','observed' if match else 'attention','SHA-256 comparison','Digest matches supplied expected value.' if match else 'Digest does not match supplied expected value.')],'A matching digest establishes byte equality against the supplied expected hash, not trusted origin or malware safety.',{'computed_sha256':actual})


def compare_manifest(raw):
    raw=mapping(raw, {'baseline','candidate'},{'baseline','candidate'})
    def entries(raw):
        need(type(raw) is list and len(raw)<=128,'Manifest must contain at most 128 entries.')
        result={}
        for item in raw:
            row=mapping(item,{'label','sha256'},{'label','sha256'}); label=text(row['label'],128)
            need(label and all(ord(c)>=32 for c in label) and label not in result,'Manifest labels must be unique nonempty logical identifiers.')
            need(isinstance(row['sha256'],str) and HEX.fullmatch(row['sha256']) is not None,'Manifest SHA-256 digest must be 64 hex characters.')
            result[label]=row['sha256'].lower()
        return result
    a=entries(raw['baseline']); b=entries(raw['candidate']); add=len(b.keys()-a.keys()); remove=len(a.keys()-b.keys()); change=sum(not hmac.compare_digest(a[k],b[k]) for k in a.keys()&b.keys())
    return report('manifest',{'baseline_entries':len(a),'candidate_entries':len(b),'added':add,'removed':remove,'digest_changed':change},[triage('manifest','attention' if add or remove or change else 'observed','Manifest comparison','Differences observed in supplied declaration sets.' if add or remove or change else 'Supplied declaration sets match.')],'Compares supplied logical labels and digests only; no directory enumeration, file reads, repairs or trust assertion. Labels and digests omitted from report.')


def ioc_match(raw):
    raw=mapping(raw,{'type','candidate','indicators'},{'type','candidate','indicators'}); kind=raw['type']; need(kind in ('domain','ipv4','ipv6','sha256'),'Unsupported exact-match indicator type.')
    def canon(v):
        if kind=='domain': return domain(v)
        if kind=='sha256': need(isinstance(v,str) and HEX.fullmatch(v) is not None,'Invalid SHA-256 indicator.');return v.lower()
        try: ip=ipaddress.ip_address(text(v,64));need(ip.version==int(kind[-1]),'Indicator IP family mismatch.');return str(ip)
        except ValueError: raise InputError('Invalid IP indicator.') from None
    candidate=canon(raw['candidate']); indicators=string_list(raw['indicators'],128,253); compared={canon(x) for x in indicators}; match=candidate in compared
    return report('ioc',{'indicator_type':kind,'unique_indicator_count':len(compared),'exact_match':match},[triage('exact-ioc','attention' if match else 'observed','Local indicator comparison','Exact match in supplied list; investigate authorized context.' if match else 'No exact match in supplied list.')],'No reputation service, enrichment, lookup, cross-domain expansion, fuzzy matching or external traffic. Raw indicators are omitted.')


def strict_json(value):
    def unique_pairs(pairs):
        out={}
        for k,v in pairs:
            if k in out: raise ValueError('duplicate key')
            out[k]=v
        return out
    def reject_constant(_): raise ValueError('invalid numeric constant')
    try: return json.loads(text(value,65536),object_pairs_hook=unique_pairs,parse_constant=reject_constant)
    except (ValueError,RecursionError): raise InputError('Invalid or ambiguous evidence JSON; duplicate keys are rejected.') from None


def dispatch(request):
    data=mapping(request,{'module','domain','authorized','payload','expected'},{'module','domain','authorized','payload'})
    need(data['authorized'] is True,'Confirm review is for your own or explicitly authorized organization assets.')
    scope=domain(data['domain']); module=data['module']; payload=data['payload']
    if isinstance(payload,str) and isinstance(module,str) and module in ('domain','email_dns','manifest','ioc','snapshot_drift'): payload=strict_json(payload)
    handlers={'domain':lambda:domain_snapshot(payload,scope),'email_dns':lambda:email_dns(payload,scope),'headers':lambda:message_headers(payload,scope),'url':lambda:url_analysis(payload,scope),'tls':lambda:cert_metadata(payload,scope),'http_headers':lambda:http_headers(payload),'hash':lambda:verify_hash(payload,data.get('expected')),'manifest':lambda:compare_manifest(payload),'ioc':lambda:ioc_match(payload),'snapshot_drift':lambda:snapshot_drift(payload,scope)}
    need(isinstance(module,str) and module in handlers,'Unsupported evidence module.')
    return handlers[module]()
