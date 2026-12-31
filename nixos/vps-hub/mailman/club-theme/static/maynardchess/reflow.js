/* Display-only reflow of HyperKitty plain-text messages. Stored mail is unchanged. */
(function (root) {
  "use strict";

  var COLONS = /^:{3,}\s*$/;
  var LIST = /^(?:[-*]|\d+[.)]|[\u2022\u2023\u25aa\u25e6]\s)/;
  var FENCE = /^\s*(```|~~~)/;
  var PROTECTED = 'blockquote, pre, code, ul, ol, li, dl, table, textarea, script, style, .quoted-text, .quoted-switch, .pgp';
  var INLINE = /^(?:A|ABBR|B|BDI|BDO|CITE|EM|I|MARK|S|SMALL|SPAN|STRONG|SUB|SUP|U|WBR)$/;

  function newState() {
    return { signature: false, customSignature: false, fence: null, list: false, footer: false };
  }

  function changesFor(text, mode, state) {
    var lines = [];
    var re = /([^\n]*)(\n|$)/g;
    var match;
    while ((match = re.exec(text)) !== null) {
      var content = match[1];
      var sep = match[2];
      var cr = content.endsWith("\r") && sep ? 1 : 0;
      lines.push({
        text: cr ? content.slice(0, -1) : content,
        start: match.index,
        end: match.index + content.length - cr,
        next: match.index + match[0].length
      });
      if (!sep) break;
    }

    var flowed = mode === "flowed" || mode === "flowed-delsp";
    var changes = [];

    function decoded(line) {
      if (flowed && line.charAt(0) === " ") return line.slice(1);
      return line;
    }

    function classify(raw) {
      if (state.signature) return { protected: true };
      if (raw === "-- " || raw === "--") {
        if (raw === "-- ") {
          state.signature = true;
          return { protected: true };
        }
      }

      var line = decoded(raw);
      if (state.customSignature) {
        if (COLONS.test(line)) state.customSignature = false;
        return { protected: true };
      }
      if (!line.trim()) {
        state.list = false;
        return { protected: true, blank: true };
      }
      var fence = FENCE.exec(line);
      if (state.fence) {
        if (fence && fence[1] === state.fence) state.fence = null;
        return { protected: true };
      }
      if (fence) {
        state.fence = fence[1];
        return { protected: true };
      }
      if (COLONS.test(line)) {
        state.customSignature = true;
        return { protected: true };
      }
      if (line === "-- ") {
        state.signature = true;
        return { protected: true };
      }
      if (/^_{20,}$/.test(line)) {
        state.footer = true;
        return { protected: true };
      }
      if (state.footer) return { protected: true };
      if (/^[ \t]/.test(raw) && (!flowed || /^[ \t]/.test(line))) {
        return { protected: true };
      }
      if (/^>/.test(line)) return { protected: true };
      if (LIST.test(line)) {
        state.list = true;
        return { protected: true };
      }
      if (state.list) return { protected: true };
      if (/^\|/.test(line)) return { protected: true };
      return { protected: false };
    }

    var kinds = lines.map(function (line) { return classify(line.text); });
    for (var i = 0; i < lines.length - 1; i++) {
      var a = lines[i];
      var b = lines[i + 1];
      if (kinds[i].protected || kinds[i + 1].protected) continue;
      if (flowed && !a.text.endsWith(" ")) continue;

      var start = a.end;
      var end = b.start;
      var replacement;
      if (flowed) {
        if (mode === "flowed-delsp") start -= 1;
        if (b.text.charAt(0) === " ") end += 1;
        replacement = "";
      } else {
        while (start > a.start && /[ \t]/.test(text.charAt(start - 1))) start--;
        replacement = " ";
      }
      changes.push({ start: start, end: end, replacement: replacement });
    }
    return changes;
  }

  function applyValues(original, changes) {
    var values = original.slice();
    var starts = [];
    var offset = 0;
    original.forEach(function (value) {
      starts.push(offset);
      offset += value.length;
    });
    for (var c = changes.length - 1; c >= 0; c--) {
      var change = changes[c];
      var inserted = false;
      for (var i = 0; i < values.length; i++) {
        var s = starts[i];
        var e = s + original[i].length;
        var a = Math.max(change.start, s);
        var b = Math.min(change.end, e);
        if (a < b) {
          values[i] = values[i].slice(0, a - s) +
            (inserted ? "" : change.replacement) +
            values[i].slice(b - s);
          inserted = true;
        }
      }
    }
    return values;
  }

  function reflowText(text, mode) {
    return applyValues([text], changesFor(text, mode || "heuristic", newState()))[0];
  }

  function collectGroups(body) {
    var groups = [];
    var active = null;

    function walk(parent) {
      Array.prototype.forEach.call(parent.childNodes, function (node) {
        if (node.nodeType === 3) {
          if (!active) {
            active = { nodes: [] };
            groups.push(active);
          }
          active.nodes.push(node);
          return;
        }
        if (node.nodeType !== 1) return;
        if (INLINE.test(node.tagName) && !node.matches(PROTECTED)) {
          walk(node);
          return;
        }
        active = null;
        if (node.tagName === "DIV" && node.classList.contains("text-muted") &&
            /^-- (?:\r?\n|$)/.test(node.textContent)) {
          groups.push({ nodes: [], signature: true });
        } else if (node.matches(PROTECTED) || node.tagName === "BR") {
          groups.push({ nodes: [] });
        } else if (node.tagName === "P" || node.tagName === "DIV") {
          walk(node);
          active = null;
        } else {
          groups.push({ nodes: [] });
        }
      });
    }
    walk(body);
    return groups;
  }

  function createController(doc) {
    var records = new WeakMap();

    function sameNodes(record, groups) {
      var nodes = [];
      groups.forEach(function (g) { nodes = nodes.concat(g.nodes); });
      if (nodes.length !== record.nodes.length) return false;
      for (var i = 0; i < nodes.length; i++) {
        if (nodes[i] !== record.nodes[i]) return false;
      }
      return true;
    }

    function display(body, record) {
      var fixed = body.classList.contains("fixed");
      record.nodes.forEach(function (node, i) {
        var current = node.nodeValue;
        if (current !== record.original[i] && current !== record.reflowed[i]) return;
        var desired = fixed ? record.original[i] : record.reflowed[i];
        if (current !== desired) node.nodeValue = desired;
      });
    }

    function process(body) {
      if (body.hasAttribute("data-mc-preserve")) return;
      var groups = collectGroups(body);
      var previous = records.get(body);
      if (previous && sameNodes(previous, groups)) {
        display(body, previous);
        return;
      }
      // Patches and other messages that HyperKitty initially renders fixed stay intact.
      if (body.classList.contains("fixed")) {
        body.setAttribute("data-mc-preserve", "");
        return;
      }

      var state = newState();
      var mode = body.getAttribute("data-mc-format") || "heuristic";
      var record = { nodes: [], original: [], reflowed: [] };
      groups.forEach(function (group) {
        if (group.signature) {
          state.signature = true;
          return;
        }
        if (!group.nodes.length) return;
        var original = group.nodes.map(function (n) { return n.nodeValue; });
        var text = original.join("");
        var values = applyValues(original, changesFor(text, mode, state));
        record.nodes = record.nodes.concat(group.nodes);
        record.original = record.original.concat(original);
        record.reflowed = record.reflowed.concat(values);
      });
      records.set(body, record);
      display(body, record);
    }

    function scan(node) {
      if (!node || node.nodeType !== 1) return;
      var parent = node.closest(".email-body");
      if (parent) process(parent);
      Array.prototype.forEach.call(node.querySelectorAll(".email-body"), function (body) {
        if (body !== parent) process(body);
      });
    }
    return { process: process, scan: scan };
  }

  var api = { reflowText: reflowText, createController: createController };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (!root.document) return;

  var doc = root.document;
  var controller = createController(doc);
  function start() {
    controller.scan(doc.documentElement);
    var observer = new root.MutationObserver(function (mutations) {
      var pending = new Set();
      mutations.forEach(function (m) {
        if (m.type === "attributes") {
          if (m.target.classList && m.target.classList.contains("email-body")) {
            pending.add(m.target);
          }
          return;
        }
        var target = m.target.nodeType === 1 ? m.target : m.target.parentElement;
        var body = target && target.closest(".email-body");
        if (body) pending.add(body);
        Array.prototype.forEach.call(m.addedNodes, function (n) {
          if (n.nodeType === 1) {
            if (n.matches(".email-body")) pending.add(n);
            Array.prototype.forEach.call(n.querySelectorAll(".email-body"), function (b) {
              pending.add(b);
            });
          }
        });
      });
      pending.forEach(function (body) {
        if (body.isConnected) controller.process(body);
      });
    });
    observer.observe(doc.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["class"]
    });
  }
  if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", start);
  else start();
})(typeof window !== "undefined" ? window : globalThis);
