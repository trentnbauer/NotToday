/** One KEY=value line that Docker Compose reads back as the same value. */
export function envLine(name: string, value: string): string {
  if (/^[\w@%+=:,./-]*$/.test(value)) return name + '=' + value;
  if (!value.includes("'")) return name + "='" + value + "'";
  return name + '="' + value.replace(/["\\]/g, '\\$&').replaceAll('$', '$$$$') + '"';
}
