const istOffset = "+05:30";
const istOffsetMilliseconds = (5 * 60 + 30) * 60_000;
const wallClock = new Intl.DateTimeFormat("en-IN", {
  timeZone: "UTC", dateStyle: "medium", timeStyle: "medium",
});

function istWallClock(value: string) {
  return new Date(new Date(value).getTime() + istOffsetMilliseconds);
}

export function formatIst(value: string): string {
  const date = istWallClock(value);
  return Number.isNaN(date.getTime()) ? value : `${wallClock.format(date)} IST`;
}

export function istToInput(value: string | null): string {
  return value ? istWallClock(value).toISOString().slice(0, 23).replace(/\.000$/, "") : "";
}

export function istFromInput(value: string): string | null {
  return value ? new Date(`${value}${istOffset}`).toISOString() : null;
}
