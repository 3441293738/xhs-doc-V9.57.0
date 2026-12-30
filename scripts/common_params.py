"""Offline reconstruction of wfc.a.b header serialization, not Shield signing.
Input must be an ordered list of [key, value] pairs. The APK iterates a Java
HashMap: do NOT sort and assume signatures will match across runtimes.
Android's one-argument URLEncoder uses its default UTF-8 charset; this module
explicitly uses UTF-8. Keys are appended verbatim; only values are encoded.
"""
import argparse
import json
import sys
import urllib.parse


def java_urlencode(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError('value must be str')
    # Python always leaves '~' unescaped, but java.net.URLEncoder escapes it.
    return urllib.parse.quote_plus(value, safe='*-._', encoding='utf-8', errors='replace').replace('~', '%7E')


def common_params(pairs):
    parts = []
    for key, value in pairs:
        if not isinstance(key, str):
            raise TypeError('key must be str')
        parts.append(key + '=' + java_urlencode(value))
    # APK appends '&' to every entry then trims leading/trailing '&'.
    return ('&'.join(parts) + ('&' if parts else '')).strip('&')


def selftest():
    vectors = [
        ('abcXYZ09.-_*', 'abcXYZ09.-_*'),
        ('a b+c/d~e', 'a+b%2Bc%2Fd%7Ee'),
        ('中文&=%', '%E4%B8%AD%E6%96%87%26%3D%25'),
        ('', ''),
    ]
    for plain, expected in vectors:
        assert java_urlencode(plain) == expected
    assert common_params([['platform','android'],['lang','zh Hans'],['empty','']]) == 'platform=android&lang=zh+Hans&empty='
    assert common_params([['b','2'],['a','1']]) == 'b=2&a=1'
    assert common_params([]) == ''
    print('PASS Java URLEncoder-compatible UTF-8 vectors, empty values, and supplied iteration order')
    print('Scope: serializer only; no device values, Java HashMap iteration emulation, or Shield generation')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('input', nargs='?', help='UTF-8 JSON list of ordered [key,value] pairs; otherwise stdin')
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    if args.input:
        with open(args.input, encoding='utf-8') as f:
            pairs = json.load(f)
    else:
        pairs = json.load(sys.stdin)
    if not isinstance(pairs, list):
        raise ValueError('input must be an ordered JSON list of pairs, not an object')
    print(common_params(pairs))


if __name__ == '__main__':
    main()
