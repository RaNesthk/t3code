import { mSource, msg } from "gt-react";

import type { MessageResolver } from "../../i18n/messages";
import { formatFixed } from "../../lib/formatBytes";

export function formatCpuPercent(value: number): string {
  // Round like toFixed first: ICU rounds ties such as 0.15 up to 0.2.
  return formatFixed(Number(value.toFixed(1)), 1);
}

export function formatDurationSeconds(value: number): string {
  const rounded = Number(value.toFixed(2));
  return formatFixed(rounded, Number.isInteger(rounded) ? 0 : 2);
}

export function formatDurationMicros(value: number): string {
  // Pick the unit after rounding so 999,995 µs never renders as "1000 ms".
  if (Math.round(value) < 1_000) return `${Math.round(value)} µs`;
  const milliseconds = value / 1_000;
  if (Number(milliseconds.toFixed(2)) < 1_000) return `${formatDurationSeconds(milliseconds)} ms`;
  return `${formatDurationSeconds(value / 1_000_000)} s`;
}

export function formatCpuTime(seconds: number, resolve: MessageResolver = mSource): string {
  const format = (value: number, digits: number) =>
    formatFixed(value, Number.isInteger(value) ? 0 : digits);
  // Pick the unit after rounding so 59.97 seconds never renders as "60s".
  const secondDigits = seconds >= 10 ? 1 : 2;
  const shortSeconds = Number(seconds.toFixed(secondDigits));
  if (shortSeconds < 60) {
    return resolve(
      msg({ context: "CPU time in seconds" })`${{ value: format(shortSeconds, secondDigits) }}s`,
    );
  }
  const minutes = seconds / 60;
  const minuteDigits = minutes >= 10 ? 1 : 2;
  const shortMinutes = Number(minutes.toFixed(minuteDigits));
  if (shortMinutes < 60) {
    return resolve(
      msg({ context: "CPU time in minutes" })`${{ value: format(shortMinutes, minuteDigits) }}m`,
    );
  }
  return resolve(
    msg({
      context: "CPU time in hours",
    })`${{ value: format(Number((seconds / 3_600).toFixed(2)), 2) }}h`,
  );
}

export function formatHistoryWindowLabel(
  windowMs: number,
  resolve: MessageResolver = mSource,
): string {
  const minutes = Math.round(windowMs / 60_000);
  const hours = Math.round(minutes / 60);
  return minutes < 60
    ? resolve(msg({ context: "diagnostics history period in minutes" })`${{ value: minutes }}m`)
    : resolve(msg({ context: "diagnostics history period in hours" })`${{ value: hours }}h`);
}
