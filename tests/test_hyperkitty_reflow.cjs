const test = require("node:test");
const assert = require("node:assert/strict");
const { reflowText } = require("../nixos/vps-hub/mailman/club-theme/static/maynardchess/reflow.js");

test("joins wrapped lines within paragraphs and preserves paragraph breaks", () => {
  assert.equal(
    reflowText("Hey everyone,\n\nWe just switched the mailing list\nover to a new setup.\n\nSee you Sunday!\n"),
    "Hey everyone,\n\nWe just switched the mailing list over to a new setup.\n\nSee you Sunday!\n"
  );
  assert.equal(reflowText("one\r\ntwo"), "one two");
  assert.equal(reflowText("Visit\nhttps://maynardchess.club/\ntoday."), "Visit https://maynardchess.club/ today.");
});

test("honors format=flowed and DelSp", () => {
  assert.equal(reflowText("soft \nwrap\nhard break\nnext \nline", "flowed"), "soft wrap\nhard break\nnext line");
  assert.equal(reflowText("日本 \n語\nfixed", "flowed-delsp"), "日本語\nfixed");
  assert.equal(reflowText("soft \n From here\nfixed", "flowed"), "soft From here\nfixed");
  assert.equal(reflowText("paragraph\n\nnext", "flowed"), "paragraph\n\nnext");
});

for (const mode of ["heuristic", "flowed", "flowed-delsp"]) {
  const end = mode === "heuristic" ? "" : " ";
  test("preserves quotes, lists, code and signatures in " + mode, () => {
    const preserved = [
      "> quoted text" + end + "\n> more quoted text\n> > nested quote",
      "- first" + end + "\n- second\n* third\n1. fourth\n2) fifth\nlist continuation",
      "    code one" + end + "\n    code two\n\tcode three",
      "```\nfenced one" + end + "\nfenced two\n```",
      "-- \nAlice" + end + "\nSecond line\n\nThird line",
      "::::::::::::::::\n| Daniel Clark" + end + "\n| Freedom Included\n::::::::::::::::",
    ];
    for (const block of preserved) assert.equal(reflowText(block, mode), block);
  });
}

test("keeps boundaries before and after protected blocks", () => {
  const input = "Intro\ncontinued\n- item\n- another\n\nNext paragraph\ncontinued\n    code\nAfter code\ncontinued\n:::\nDaniel\n:::\n\nFooter text\ncontinued";
  assert.equal(
    reflowText(input),
    "Intro continued\n- item\n- another\n\nNext paragraph continued\n    code\nAfter code continued\n:::\nDaniel\n:::\n\nFooter text continued"
  );
});

test("preserves an unclosed custom signature", () => {
  assert.equal(reflowText("Hello\nworld\n:::\nDaniel\nClub"), "Hello world\n:::\nDaniel\nClub");
  assert.equal(reflowText(""), "");
});
