/**
 * The builtins a policy may call that opa's WebAssembly leaves to whoever runs
 * it, as `loadPolicy` takes them: the time now, and the date it is somewhere,
 * as a budget asks which of its years is in effect today. Each is as opa
 * itself has it, so a policy answers the same run either way.
 */

/** `time.date`'s argument: nanoseconds since 1970, in UTC, or with a time zone as `[ns, "America/New_York"]`. */
type DateArgument = number | [number, string]

const dayIn = (ns: number, zone: string): [number, number, number] => {
  // "" is UTC, as in opa; "Local" is wherever this runs.
  const timeZone = zone === '' ? 'UTC' : zone === 'Local' ? undefined : zone
  const parts = new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: 'numeric', day: 'numeric' }).formatToParts(new Date(Math.floor(ns / 1e6)))
  const part = (type: string) => Number(parts.find((candidate) => candidate.type === type)!.value)
  return [part('year'), part('month'), part('day')]
}

export const BUILTINS = {
  'time.now_ns': (): number => Date.now() * 1e6,
  'time.date': (argument: DateArgument): [number, number, number] => (Array.isArray(argument) ? dayIn(argument[0], argument[1]) : dayIn(argument, 'UTC')),
}
