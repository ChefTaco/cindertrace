/**
 * Text that came from collected events (a case title or summary), made safe to place in a
 * chat message. The result is one inline code span, so a chat client shows the characters
 * as they are instead of reading them as formatting or links, and it can name nobody:
 * every "@" is followed by a zero-width space, which chat servers do not read as a mention.
 */
export function chatLiteral(value: string, maxLength = 300): string {
  const line = value
    // Control characters, line breaks and the characters that reorder or hide text.
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/gu, " ")
    .replace(/[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/gu, "")
    .replace(/\s+/gu, " ")
    .trim();
  const characters = [...line];
  const cut =
    characters.length > maxLength
      ? characters.slice(0, maxLength).join("").trimEnd() + "…"
      : line;
  const literal = cut
    .replaceAll("`", "'")
    .replace(/[@\uff20\ufe6b]/gu, "@\u200b")
    .replaceAll("://", ":\u200b//");
  return "`" + (literal || "-") + "`";
}

/** The chat message for a case that was opened, reopened or escalated. */
export function caseNotificationMessage(
  row: { id: string; severity: string; title: string; summary: string },
  transition: "opened" | "reopened" | "escalated",
): string {
  return [
    `**Security Fusion ${row.severity.toUpperCase()} case ${transition}**`,
    chatLiteral(row.title, 200),
    chatLiteral(row.summary, 500),
    `Case: ${row.id}`,
  ].join("\n");
}
