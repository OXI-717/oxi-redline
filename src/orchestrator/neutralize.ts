// Untrusted text can carry the control tokens of a chat template. Before it
// reaches a model, their brackets are replaced with look-alikes: a person still
// reads them, a tokenizer no longer does. Stored evidence keeps its bytes, so
// its hashes stay true.
const CONTROL_TOKEN =
  /<｜(?:User|Assistant|(?:begin|end)▁of▁sentence)｜>|<\|[^|<>\r\n]{0,64}\|>|<\/?[ \t]*system[ \t]*>|\[\/?[ \t]*INST[ \t]*\]|<<\/?[ \t]*SYS[ \t]*>>/gi;
const LOOK_ALIKE: Record<string, string> = { "<": "‹", ">": "›", "[": "⟦", "]": "⟧" };

export const neutralizeModelTokens = (text: string): string =>
  text
    .replace(/\p{Default_Ignorable_Code_Point}/gu, "")
    .replace(CONTROL_TOKEN, (token) => token.replace(/[<>[\]]/g, (bracket) => LOOK_ALIKE[bracket]!));
