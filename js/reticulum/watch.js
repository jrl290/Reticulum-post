// SPDX-License-Identifier: MIT
// Copyright (c) 2026 James LaFarge
//
// DESIGN_PRINCIPLES §1 watches. They log; they never decide an outcome.
//
//   LateWatch      an operation that should succeed within 5 seconds of its
//                  start: a success later than that is logged once.
//   ProgressWatch  a bulk transfer (a Resource): from its start, a silence
//                  longer than 5 seconds between two signs of progress is
//                  logged once per silence (decided 2026-09-30).
//
// Exactly 5 seconds is within the rule.

export const RULE_SECONDS = 5;

/** A §1 violation, as one log line. */
function violation(endpoint, message, details) {
  endpoint.log('error', `DESIGN_PRINCIPLES §1 violation: ${message}`, details);
}

export class LateWatch {
  // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
  constructor(endpoint, what, details = {}) {
    this.endpoint = endpoint;
    this.what = what;
    this.details = details;
    this.startedAt = endpoint.clock.now();
    this.ended = false;
  }

  /** The operation succeeded now; logs once when that is later than 5 seconds after the start. */
  succeeded() {
    if (this.ended) return;
    this.ended = true;
    const took = this.endpoint.clock.now() - this.startedAt;
    if (took > RULE_SECONDS) {
      // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
      violation(this.endpoint, `${this.what} succeeded ${took.toFixed(3)} s after it started`, { ...this.details, seconds: took });
    }
  }

  /** The operation ended another way; nothing is logged. */
  cancel() {
    this.ended = true;
  }
}

export class ProgressWatch {
  // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1 (bulk transfers)
  constructor(endpoint, what, details = {}) {
    this.endpoint = endpoint;
    this.what = what;
    this.details = details;
    this.last = endpoint.clock.now();
    this.reported = false;
    this.stopped = false;
    this.timer = null;
    this._arm(RULE_SECONDS + 0.001);
  }

  _arm(seconds) {
    this.timer = this.endpoint.clock.after(seconds, () => this._check());
  }

  // The timer is armed once and looks again when it finds progress since,
  // so a transfer of thousands of parts does not set thousands of timers.
  _check() {
    this.timer = null;
    if (this.stopped || this.reported) return;
    const silent = this.endpoint.clock.now() - this.last;
    if (silent > RULE_SECONDS) {
      this.reported = true;
      // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1 (bulk transfers)
      violation(this.endpoint, `${this.what} showed no progress for more than ${RULE_SECONDS} s`, { ...this.details, seconds: silent });
      return;
    }
    // Exactly 5 seconds is within the rule: look again just after it.
    this._arm(RULE_SECONDS - silent + 0.001);
  }

  /** A sign of progress: a part, a request answered, a hashmap update, the proof. */
  progress() {
    if (this.stopped) return;
    this.last = this.endpoint.clock.now();
    this.reported = false;
    if (!this.timer) this._arm(RULE_SECONDS + 0.001);
  }

  /** The transfer ended (complete, failed, cancelled, closed). */
  stop() {
    this.stopped = true;
    if (this.timer) this.timer.cancel();
    this.timer = null;
  }
}
