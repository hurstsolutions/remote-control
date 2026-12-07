import { describe, expect, it } from "vitest";
import { PaintAcks } from "./acks";

function setup(fail = false) {
  const calls: Array<[string, number]> = [];
  const resolvers: Array<() => void> = [];
  const acks = new PaintAcks((sessionId, bytes) => {
    calls.push([sessionId, bytes]);
    return new Promise<void>((resolve, reject) => resolvers.push(fail ? () => reject(new Error("gone")) : resolve));
  });
  const settle = async () => {
    resolvers.shift()?.();
    // Let the promise chain (.catch, .finally) run.
    for (let i = 0; i < 5; i++) await Promise.resolve();
  };
  return { acks, calls, settle };
}

describe("PaintAcks", () => {
  it("keeps one report in flight and batches the rest", async () => {
    const { acks, calls, settle } = setup();
    acks.start("s1");
    acks.painted(100);
    acks.painted(20);
    acks.painted(3);
    expect(calls).toEqual([["s1", 100]]);
    await settle();
    expect(calls).toEqual([["s1", 100], ["s1", 23]]);
    await settle();
    expect(calls).toHaveLength(2);
  });

  it("holds bytes painted before the session id is known", () => {
    const { acks, calls } = setup();
    acks.painted(50);
    acks.painted(7);
    expect(calls).toEqual([]);
    acks.start("s2");
    expect(calls).toEqual([["s2", 57]]);
  });

  it("goes on after a failed report", async () => {
    const { acks, calls, settle } = setup(true);
    acks.start("s3");
    acks.painted(10);
    acks.painted(5);
    await settle();
    expect(calls).toEqual([["s3", 10], ["s3", 5]]);
  });

  it("reports nothing after stop", async () => {
    const { acks, calls, settle } = setup();
    acks.start("s4");
    acks.painted(10);
    acks.painted(5);
    acks.stop();
    await settle();
    acks.painted(1);
    expect(calls).toEqual([["s4", 10]]);
  });
});
