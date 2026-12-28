## The JSON output accepts every number a depfile can hold.
##
## Process and thread numbers are 64-bit fields that both readers pass through
## unchecked, so a damaged file can carry any value. `recordJson` used to
## convert them to `int`: from 2^63 on (from 2^31 on a 32-bit host) that is a
## Defect, which ended the program that printed the file.
##
## Pure `io_mon/{types,render}` - portable tier, every OS.

import foreign_preload_isolation

import std/[json, strutils, unittest]

import io_mon/render
import io_mon/types

suite "io-mon JSON output: numbers of any size":
  test "t_a_record_is_rendered_whatever_its_numbers_are":
    for wide in [0'u64, 4711, 1'u64 shl 31, uint64(high(int64)),
        1'u64 shl 63, high(uint64)]:
      for signed in [low(int64), -1'i64, 0, high(int64)]:
        checkpoint($wide & ", result " & $signed)
        let record = MonitorRecord(kind: mrProcessStart,
          observationKind: moProcessStart, seq: wide, osPid: wide,
          parentOsPid: wide, threadId: wide, childOsPid: wide, result: signed,
          flags: high(uint32))
        let text = $recordJson(record)
        # Compared as text: a consumer's own integer type may be narrower.
        for name in ["seq", "osPid", "parentOsPid", "threadId", "childOsPid"]:
          check ("\"" & name & "\":" & $wide & ",") in text
        check ("\"result\":" & $signed & ",") in text
        check ("\"flags\":" & $high(uint32) & ",") in text
        # Still a JSON document.
        check parseJson(text).kind == JObject

  test "t_an_ordinary_number_stays_an_integer":
    let node = recordJson(MonitorRecord(kind: mrProcessStart,
      observationKind: moProcessStart, osPid: 4711))
    check node["osPid"].kind == JInt
    check node["osPid"].getInt == 4711
