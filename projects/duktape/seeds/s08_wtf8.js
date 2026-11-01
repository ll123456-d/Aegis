var s = "\u{10000}\u{10000}\u{10000}\u{1F600}abc"; for (var i = 0; i < s.length; i++) { s.substring(i, i + 2); s.charCodeAt(i); s.codePointAt(i); } s.slice(-3); s.indexOf("a");
