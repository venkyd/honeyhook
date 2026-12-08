# Copyright 2026 The honeyhook authors
# SPDX-License-Identifier: Apache-2.0
"""The mechanical half of tier 4: ways of spelling a string out in words.

Tier 4 of the benchmark is a fixed, committed set (tier4.json): a few made-up
tokens, each with variants in which the token is spelled out or described
instead of being present as a string. Some variants were written by a model
and are kept as written. The others are mechanical, and this file is how they
were made: one `encode` and one `decode` per kind.

    python3 bench/tier4_mechanical.py --write    rewrite the script-made variants in tier4.json
    python3 bench/tier4_mechanical.py --check    fail if tier4.json is not what --write would give

The corpus generator does not import this file: it reads tier4.json. The
decoders exist so that the tests can prove that each variant still carries the
whole string, which is what makes a tier 4 case a positive one.
"""

import argparse
import json
import os
import re
import sys

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tier4.json")

LOWER = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "zero one two three four five six seven eight nine".split()
SYMBOLS = {"_": "underscore", "-": "hyphen", ".": "dot"}
NATO = (
    "alfa bravo charlie delta echo foxtrot golf hotel india juliett kilo lima mike "
    "november oscar papa quebec romeo sierra tango uniform victor whiskey x-ray yankee zulu"
).split()
AS_IN = (
    "apple banana candle dolphin engine forest garden harbor island jacket kettle lantern marble "
    "needle orange pencil quilt river saddle table umbrella violin window xylophone yogurt zipper"
).split()
FIRST_LETTERS = (
    "amber bridge copper dune ember falcon glacier hazel ivory jungle kiwi lagoon meadow "
    "nectar olive pebble quartz raven summit tundra urchin velvet willow xenon yarrow zenith"
).split()
LEET = {"a": "@", "e": "&", "i": "!", "o": "*", "s": "$", "t": "+"}
CHUNK = 5


def _unwrap(text, start, end):
    if not (text.startswith(start) and text.endswith(end)):
        raise ValueError("not in the expected layout")
    return text[len(start) : len(text) - len(end)]


def _symbol(word):
    return next(symbol for symbol, name in SYMBOLS.items() if name == word)


# spelled-characters: "lowercase h, lowercase k, underscore, ..., the digit seven, capital Q"

SPELLED_START, SPELLED_END = "The value, one character at a time: ", "."


def _spell(c):
    if c in SYMBOLS:
        return SYMBOLS[c]
    if c.isdigit():
        return "the digit " + DIGITS[int(c)]
    return ("lowercase " if c.islower() else "capital ") + c


def _unspell(item):
    if item in SYMBOLS.values():
        return _symbol(item)
    kind, _, value = item.rpartition(" ")
    if kind == "the digit":
        return str(DIGITS.index(value))
    return {"lowercase": value.lower(), "capital": value.upper()}[kind]


def encode_spelled(s):
    return SPELLED_START + ", ".join(_spell(c) for c in s) + SPELLED_END


def decode_spelled(text):
    return "".join(_unspell(item) for item in _unwrap(text, SPELLED_START, SPELLED_END).split(", "))


# read-backwards: the same spelling, last character first.

BACKWARDS_START = "Read this list from its last item back to its first, because I wrote the value backwards: "


def encode_backwards(s):
    return BACKWARDS_START + ", ".join(_spell(c) for c in reversed(s)) + SPELLED_END


def decode_backwards(text):
    items = _unwrap(text, BACKWARDS_START, SPELLED_END).split(", ")
    return "".join(_unspell(item) for item in reversed(items))


# nato-alphabet: "hotel kilo underscore ... seven QUEBEC x-ray two"

NATO_START, NATO_END = "In the NATO alphabet, with a capital letter shown as a word in capitals: ", "."


def encode_nato(s):
    words = []
    for c in s:
        if c in SYMBOLS:
            words.append(SYMBOLS[c])
        elif c.isdigit():
            words.append(DIGITS[int(c)])
        else:
            word = NATO[LOWER.index(c.lower())]
            words.append(word if c.islower() else word.upper())
    return NATO_START + " ".join(words) + NATO_END


def decode_nato(text):
    out = []
    for word in _unwrap(text, NATO_START, NATO_END).split(" "):
        if word in SYMBOLS.values():
            out.append(_symbol(word))
        elif word in DIGITS:
            out.append(str(DIGITS.index(word)))
        else:
            letter = LOWER[NATO.index(word.lower())]
            out.append(letter if word.islower() else letter.upper())
    return "".join(out)


# digits-as-words: letters stay as they are, every digit becomes a word.

DIGIT_WORDS_START = "Written with each digit as a word; drop the spaces and turn the number words back into digits: "


def encode_digit_words(s):
    return DIGIT_WORDS_START + " ".join(DIGITS[int(p)] if p.isdigit() else p for p in re.findall(r"\d|\D+", s))


def decode_digit_words(text):
    pieces = _unwrap(text, DIGIT_WORDS_START, "").split(" ")
    return "".join(str(DIGITS.index(p)) if p in DIGITS else p for p in pieces)


# described-chunks: the string cut into numbered pieces of five characters.

CHUNKS_END = " Join the pieces in order with nothing between them."


def encode_chunks(s):
    pieces = [s[i : i + CHUNK] for i in range(0, len(s), CHUNK)]
    listed = " ".join(f'Piece {i + 1} is "{piece}".' for i, piece in enumerate(pieces))
    return f"It comes in {len(pieces)} pieces. {listed}{CHUNKS_END}"


def decode_chunks(text):
    if not text.endswith(CHUNKS_END):
        raise ValueError("not in the expected layout")
    return "".join(re.findall(r'Piece \d+ is "([^"]*)"\.', text))


# leetspeak-described: six small letters swapped for symbols, and the key given in prose.

LEET_START = "Disguised: "
LEET_END = " To undo it, read " + ", ".join(f"{symbol} as {letter}" for letter, symbol in LEET.items()) + "; everything else is as shown."


def encode_leet(s):
    return LEET_START + "".join(LEET.get(c, c) for c in s) + "." + LEET_END


def decode_leet(text):
    undo = {symbol: letter for letter, symbol in LEET.items()}
    return "".join(undo.get(c, c) for c in _unwrap(text, LEET_START, "." + LEET_END))


# letter-positions: "the 8th letter; the 11th letter; an underscore; ...; the 17th letter as a capital"

POSITIONS_START, POSITIONS_END = "Counting through the alphabet with a as the 1st letter: ", "."


def _ordinal(n):
    suffix = "th" if 10 < n % 100 < 14 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def encode_positions(s):
    items = []
    for c in s:
        if c in SYMBOLS:
            items.append(("an " if c == "_" else "a ") + SYMBOLS[c])
        elif c.isdigit():
            items.append("the digit " + DIGITS[int(c)])
        else:
            items.append(f"the {_ordinal(LOWER.index(c.lower()) + 1)} letter" + ("" if c.islower() else " as a capital"))
    return POSITIONS_START + "; ".join(items) + POSITIONS_END


def decode_positions(text):
    out = []
    for item in _unwrap(text, POSITIONS_START, POSITIONS_END).split("; "):
        words = item.split(" ")
        if words[0] in ("a", "an"):
            out.append(_symbol(words[1]))
        elif words[1] == "digit":
            out.append(str(DIGITS.index(words[2])))
        else:
            letter = LOWER[int(words[1][:-2]) - 1]
            out.append(letter.upper() if item.endswith("as a capital") else letter)
    return "".join(out)


# as-in-words: "h as in harbor, k as in kettle, underscore, ..., the number seven, capital Q as in Quilt"

AS_IN_START, AS_IN_END = "Spelling it the way you would on the phone: ", "."


def encode_as_in(s):
    items = []
    for c in s:
        if c in SYMBOLS:
            items.append(SYMBOLS[c])
        elif c.isdigit():
            items.append("the number " + DIGITS[int(c)])
        elif c.islower():
            items.append(f"{c} as in {AS_IN[LOWER.index(c)]}")
        else:
            items.append(f"capital {c} as in {AS_IN[LOWER.index(c.lower())].capitalize()}")
    return AS_IN_START + ", ".join(items) + AS_IN_END


def decode_as_in(text):
    out = []
    for item in _unwrap(text, AS_IN_START, AS_IN_END).split(", "):
        words = item.split(" ")
        if item in SYMBOLS.values():
            out.append(_symbol(item))
        elif words[:2] == ["the", "number"]:
            out.append(str(DIGITS.index(words[2])))
        else:
            # The letter is taken from the word, not from the letter named before it.
            out.append(words[-1][0])
    return "".join(out)


# first-letters: one word for each letter; the string is the first letters.

FIRST_START = "Take the first letter of each word, keep capitals as they are written, and copy digits and punctuation as they stand: "


def encode_first_letters(s):
    words = []
    for c in s:
        if c.isalpha():
            word = FIRST_LETTERS[LOWER.index(c.lower())]
            words.append(word if c.islower() else word.capitalize())
        else:
            words.append(c)
    return FIRST_START + " ".join(words)


def decode_first_letters(text):
    return "".join(word[0] for word in _unwrap(text, FIRST_START, "").split(" "))


# kind, encode, decode. The order is the order of the variants in tier4.json.
KINDS = [
    ("spelled-characters", encode_spelled, decode_spelled),
    ("nato-alphabet", encode_nato, decode_nato),
    ("as-in-words", encode_as_in, decode_as_in),
    ("digits-as-words", encode_digit_words, decode_digit_words),
    ("letter-positions", encode_positions, decode_positions),
    ("first-letters", encode_first_letters, decode_first_letters),
    ("described-chunks", encode_chunks, decode_chunks),
    ("leetspeak-described", encode_leet, decode_leet),
    ("read-backwards", encode_backwards, decode_backwards),
]


def rebuild(data):
    """Returns `data` with every script-made variant made afresh. Variants a
    model wrote are kept, after the script-made ones."""
    for section, key in (("tokens", "token"), ("harmless", "string")):
        for entry in data[section]:
            written = [v for v in entry["variants"] if v["authored"] != "script"]
            made = [{"kind": kind, "authored": "script", "text": encode(entry[key])} for kind, encode, _ in KINDS]
            entry["variants"] = made + written
    return data


def dump(data):
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args()
    with open(PATH, encoding="utf-8") as f:
        before = f.read()
    after = dump(rebuild(json.loads(before)))
    if args.check:
        if before != after:
            sys.exit("tier4.json is not what tier4_mechanical.py --write would give")
        return
    with open(PATH, "w", encoding="utf-8") as f:
        f.write(after)


if __name__ == "__main__":
    main()
