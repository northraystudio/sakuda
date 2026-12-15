/** HTTP header names are case-insensitive (RFC 9110 §5.1): `authorization`
 * saved on a site and `Authorization` in its token-refresh settings name the
 * same header. Every comparison of header names goes through here. */
export function sameHeaderName(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase()
}
