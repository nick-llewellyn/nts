// Which clock the Get Time action (GUI) or `--clock-mode` (CLI) runs on.
//
// Kept in its own pure-Dart file so the CLI can name the modes without
// importing `app_state.dart`, which pulls in Flutter and cannot be
// compiled by a plain `dart run`. `app_state.dart` re-exports it, so
// GUI code is unchanged.

/// Clock the Get Time action runs on.
enum ClockMode {
  /// `NtsClient.getTime`: an `NtsSyncedTime` on the best-effort
  /// `MonotonicClock`, which carries no provenance and can switch to a
  /// suspend-frozen counter without telling the caller.
  legacy,

  /// `NtsClient.getTimeStrict`: a `StrictSyncedTime` bound to a
  /// resolved `StrictClockContext`, failing closed instead of falling
  /// back.
  strict,

  /// Both against the same server, back to back, followed by one line
  /// comparing the two projections taken at the same instant.
  compare,
}
