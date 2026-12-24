/*
 * PacCrypt DEV-ONLY mock of the Patchwork SDK (window.Patchwork), written from the public
 * SDK 2.7 reference in PatchworkDOCS/api/. It is served by `vite dev` at /__pw/sdk/v1/patchwork.js
 * and is NEVER part of a build: CI fails if dist/ contains __pw/.
 *
 * Pick a mode with the query string:
 *   ?pw=framed            (default) framed, signed in
 *   ?pw=off               not framed: every call rejects with `unavailable`
 *   ?pw=signedout         framed, signed out
 *   ?pw=direct            direct play, signed in
 *   ?pw=direct-signedout  direct play, signed out (PacShare pickup mode)
 *   ?as=ghostbyte         sign in as another sample persona (open two tabs to test chat)
 *   &unverified=1         signed in but email not confirmed
 *   &friends=15           pad the friends list out to this many
 *   &dm=none              no direct-message chats exist until openDm() makes one
 *   &newchat=no           the player says no to every new chat
 *
 * Social shapes follow the launcher, not just the docs: `with` is an object, message `id` and
 * `at` are numbers, a friend in a game is `playing`, and mp `me`/`from` are member ids.
 *
 * Data lives in localStorage under "pwmock:". Chat, invites and pw.mp rooms work between
 * tabs of the same browser through BroadcastChannel.
 */
(function () {
  'use strict';
  var q = new URLSearchParams(location.search);
  var mode = q.get('pw') || 'framed';
  var framed = mode !== 'off';
  var direct = mode.indexOf('direct') === 0;
  var personas = {
    pixelfox: { displayName: 'Pixel Fox', memberSince: '2025-06-02' },
    ghostbyte: { displayName: 'Ghost Byte', memberSince: '2025-09-14' },
    cherrybit: { displayName: 'Cherry Bit', memberSince: '2026-01-20' },
  };
  var me = q.get('as') && personas[q.get('as')] ? q.get('as') : 'pixelfox';
  // Extra friends to fill a list: long, short and offline ones.
  ('nullbyte salted_hash ciphermonk a_very_long_name_020 kilo vector_vex ada_loop moss tapeworm99 ' +
    'quietstorm zed hexadecimalina paperclip orbit_owl')
    .split(' ')
    .slice(0, Math.max(0, Number(q.get('friends') || 0) - 2))
    .forEach(function (u, i) {
      personas[u] = { displayName: u, memberSince: '2026-02-01', state: ['offline', 'online', 'playing'][i % 3] };
    });
  var signedIn = framed && mode.indexOf('signedout') < 0;
  var verified = q.get('unverified') !== '1';
  var LIMITS = { slots: Number(q.get('slots') || 8), slotBytes: Number(q.get('slotBytes') || 2 * 1024 * 1024) };

  function err(code, msg) {
    var e = new Error(msg || code);
    e.code = code;
    return e;
  }
  function delay(v) {
    return new Promise(function (r) {
      setTimeout(function () {
        r(v);
      }, 30 + Math.random() * 60);
    });
  }
  function fail(code) {
    return new Promise(function (_, rej) {
      setTimeout(function () {
        rej(err(code));
      }, 20);
    });
  }
  function ls(key, val) {
    var k = 'pwmock:' + key;
    if (val === undefined) {
      var raw = localStorage.getItem(k);
      return raw == null ? null : JSON.parse(raw);
    }
    if (val === null) localStorage.removeItem(k);
    else localStorage.setItem(k, JSON.stringify(val));
  }
  function player() {
    if (!signedIn) return { signedIn: false };
    var p = personas[me];
    var avatar =
      'data:image/svg+xml;utf8,' +
      encodeURIComponent(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 10'><rect width='10' height='10' fill='#0d1130'/><text x='5' y='7.4' font-size='7' text-anchor='middle' fill='#ffd400'>" +
          p.displayName[0] +
          '</text></svg>',
      );
    return {
      signedIn: true,
      username: me,
      displayName: p.displayName,
      avatar: avatar,
      profileUrl: 'mock://u/' + me,
      memberSince: p.memberSince,
      studio: false,
      can: { saves: verified, leaderboards: verified, achievements: verified },
    };
  }
  // Every call: unavailable when unframed, not_signed_in / not_verified as documented.
  function guard(needsPlayer, needsVerified) {
    if (!framed) return 'unavailable';
    if (needsPlayer && !signedIn) return 'not_signed_in';
    if (needsVerified && !verified) return 'not_verified';
    return null;
  }
  function call(needsPlayer, needsVerified, fn) {
    return function () {
      var g = guard(needsPlayer, needsVerified);
      if (g) return fail(g);
      try {
        var out = fn.apply(null, arguments);
        if (out && out.__error) return fail(out.__error);
        return delay(out);
      } catch (e) {
        return fail(e.code || 'error');
      }
    };
  }
  function rate(bucket, max, windowMs) {
    var now = Date.now();
    var key = 'rate:' + me + ':' + bucket;
    var hits = (ls(key) || []).filter(function (t) {
      return now - t < windowMs;
    });
    if (hits.length >= max) return false;
    hits.push(now);
    ls(key, hits);
    return true;
  }

  var playerListeners = [];
  // Settings the dev set in the studio: ?set.argon2MemoryMiB=16 overrides one (tests use this).
  var settingsDefaults = {};
  q.forEach(function (v, k) {
    if (k.indexOf('set.') !== 0) return;
    settingsDefaults[k.slice(4)] = v === 'true' ? true : v === 'false' ? false : /^-?\d+(\.\d+)?$/.test(v) ? Number(v) : v;
  });

  // ---- saves ----
  function savesKey() {
    return 'saves:' + me;
  }
  function savesAll() {
    return ls(savesKey()) || {};
  }
  var saves = {
    save: call(true, true, function (slot, data) {
      if (!/^[A-Za-z0-9_-]{1,32}$/.test(slot)) return { __error: 'invalid' };
      if (!rate('saves', 30, 60000)) return { __error: 'rate_limited' };
      var all = savesAll();
      var text = typeof data === 'string' ? data : JSON.stringify(data);
      var bytes = new Blob([text]).size;
      if (bytes > LIMITS.slotBytes) return { __error: 'too_large' };
      if (!all[slot] && Object.keys(all).length >= LIMITS.slots) return { __error: 'too_many_slots' };
      var updatedAt = new Date().toISOString();
      all[slot] = { data: data, bytes: bytes, updatedAt: updatedAt };
      ls(savesKey(), all);
      return { slot: slot, bytes: bytes, updatedAt: updatedAt };
    }),
    load: call(true, true, function (slot) {
      var s = savesAll()[slot];
      return s ? s.data : null;
    }),
    list: call(true, true, function () {
      var all = savesAll();
      return {
        slots: LIMITS.slots,
        slotBytes: LIMITS.slotBytes,
        saves: Object.keys(all).map(function (k) {
          return { slot: k, bytes: all[k].bytes, updatedAt: all[k].updatedAt };
        }),
      };
    }),
    delete: call(true, true, function (slot) {
      var all = savesAll();
      var had = !!all[slot];
      delete all[slot];
      ls(savesKey(), all);
      return { deleted: had };
    }),
  };

  // ---- leaderboards / achievements / stats ----
  var achListeners = [];
  function achKey() {
    return 'ach:' + me;
  }
  var leaderboards = {
    list: call(false, false, function () {
      return [
        { id: 'pacman-high-score', name: 'Bit Heist high score', sort: 'desc', format: 'number', decimals: 0, level: 'open', team: false },
      ];
    }),
    submitScore: call(true, true, function (board, score) {
      if (typeof score !== 'number' || !isFinite(score)) return { __error: 'invalid' };
      if (!rate('scores', 30, 60000)) return { __error: 'rate_limited' };
      var key = 'lb:' + board;
      var rows = ls(key) || {};
      var prev = rows[me];
      var improved = !prev || score > prev.score;
      if (improved) rows[me] = { score: score, at: new Date().toISOString() };
      ls(key, rows);
      var best = rows[me].score;
      if (board === 'pacman-high-score' && best >= 1000) achievementsUnlock('pacman-1000');
      var rank =
        Object.keys(rows)
          .map(function (k) {
            return rows[k].score;
          })
          .filter(function (s) {
            return s > best;
          }).length + 1;
      return { best: best, improved: improved, rank: rank };
    }),
    top: call(false, false, function (board, opts) {
      var rows = ls('lb:' + board) || {};
      var seed = { ghostbyte: 2410, cherrybit: 1320 };
      Object.keys(seed).forEach(function (k) {
        if (!rows[k]) rows[k] = { score: seed[k], at: '2026-12-01T00:00:00Z' };
      });
      var list = Object.keys(rows)
        .map(function (k) {
          return { username: k, displayName: personas[k] ? personas[k].displayName : k, score: rows[k].score, at: rows[k].at, unverified: true };
        })
        .sort(function (a, b) {
          return b.score - a.score;
        })
        .slice(0, (opts && opts.limit) || 10)
        .map(function (r, i) {
          r.rank = i + 1;
          return r;
        });
      return { board: board, scores: list };
    }),
    around: call(true, true, function (board) {
      var rows = ls('lb:' + board) || {};
      return { me: rows[me] ? { rank: 1, username: me, score: rows[me].score } : null, scores: [], held: [] };
    }),
  };
  function achievementsUnlock(id) {
    var got = ls(achKey()) || {};
    var isNew = !got[id];
    if (isNew) {
      got[id] = new Date().toISOString();
      ls(achKey(), got);
      achListeners.forEach(function (cb) {
        cb({ id: id });
      });
      console.info('[pw mock] Achievement unlocked:', id);
    }
    return { unlocked: true, new: isNew, unlockedAt: got[id] };
  }
  var achievements = {
    list: call(false, false, function () {
      var got = ls(achKey()) || {};
      return Object.keys(got).map(function (id) {
        return { id: id, name: id, description: '', hidden: false, unlocked: true, unlockedAt: got[id], progress: null };
      });
    }),
    unlock: call(true, true, function (id) {
      if (!rate('ach', 60, 60000)) return { __error: 'rate_limited' };
      return achievementsUnlock(id);
    }),
    onUnlock: function (cb) {
      achListeners.push(cb);
      return function () {
        achListeners = achListeners.filter(function (x) {
          return x !== cb;
        });
      };
    },
  };
  var stats = {
    get: call(true, true, function (key) {
      var all = ls('stats:' + me) || {};
      return key ? { value: all[key] || 0 } : all;
    }),
    add: call(true, true, function (key, n) {
      if (!rate('stats', 60, 60000)) return { __error: 'rate_limited' };
      var all = ls('stats:' + me) || {};
      all[key] = (all[key] || 0) + (n == null ? 1 : n);
      ls('stats:' + me, all);
      return { value: all[key] };
    }),
    set: call(true, true, function (key, n) {
      var all = ls('stats:' + me) || {};
      all[key] = n;
      ls('stats:' + me, all);
      return { value: n };
    }),
  };

  // ---- social: friends, chat, invites (between tabs) ----
  var bus = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('pwmock') : null;
  var chatListeners = [];
  var inviteListeners = [];
  var consent = function () {
    var v = ls('consent:' + me);
    if (v === null) {
      v = q.get('consent') !== 'no';
      ls('consent:' + me, v);
    }
    return v;
  };
  function convId(a, b) {
    return 'dm:' + [a, b].sort().join('+');
  }
  var friends = {
    list: call(true, false, function () {
      if (!consent()) return { __error: 'refused' };
      return Object.keys(personas)
        .filter(function (u) {
          return u !== me;
        })
        .map(function (u) {
          return { username: u, displayName: personas[u].displayName, presence: personas[u].state ? { state: personas[u].state } : { state: 'playing', game: 'paccrypt' } };
        });
    }),
    request: call(true, false, function () {
      return { relation: 'friends' };
    }),
    onChange: function () {
      return function () {};
    },
  };
  var chat = {
    conversations: call(true, false, function () {
      if (!consent()) return { __error: 'refused' };
      return Object.keys(personas)
        .filter(function (u) {
          return u !== me && (q.get('dm') !== 'none' || ls('dm-open:' + convId(me, u)));
        })
        .map(function (u) {
          return {
            id: convId(me, u),
            kind: 'dm',
            title: personas[u].displayName,
            with: { username: u, displayName: personas[u].displayName },
            unread: 0,
          };
        });
    }),
    // 50 to a page, oldest first, ending before message `before`.
    history: call(true, false, function (id, before) {
      if (!consent()) return { __error: 'refused' };
      var all = (ls('chat:' + id) || []).filter(function (m) {
        return !before || m.id < before;
      });
      return all.slice(-50).map(function (m) {
        return Object.assign({}, m, { mine: !!m.from && m.from.username === me });
      });
    }),
    send: call(true, true, function (id, text) {
      if (!consent()) return { __error: 'refused' };
      if (typeof text !== 'string' || text.length > 500) return { __error: 'invalid' };
      if (!rate('chat', 6, 12000)) return { __error: 'rate_limited' };
      var msg = {
        id: Date.now() * 1000 + Math.floor(Math.random() * 1000),
        from: { username: me, displayName: personas[me].displayName },
        // The launcher's word filter stars out the whole word: ?mask=PCKEY1 imitates that.
        text: q.get('mask') && text.indexOf(q.get('mask')) >= 0 ? '***' : text,
        at: Date.now(),
      };
      var hist = ls('chat:' + id) || [];
      hist.push(msg);
      ls('chat:' + id, hist.slice(-500));
      if (bus) bus.postMessage({ t: 'chat', conversation: id, message: msg });
      // The launcher tells the sender's own page about it too.
      setTimeout(function () {
        chatListeners.forEach(function (cb) {
          cb({ conversation: id, message: Object.assign({}, msg, { mine: true }) });
        });
      }, 10);
      return Object.assign({}, msg, { mine: true });
    }),
    onMessage: function (cb) {
      chatListeners.push(cb);
      return function () {
        chatListeners = chatListeners.filter(function (x) {
          return x !== cb;
        });
      };
    },
    // The launcher asks the player before it makes a new chat; here they say yes unless newchat=no.
    openDm: call(true, false, function (u) {
      if (!consent()) return { __error: 'refused' };
      if (!personas[u] || u === me) return { __error: 'not_found' };
      var id = convId(me, u);
      if (q.get('dm') === 'none' && !ls('dm-open:' + id)) {
        if (q.get('newchat') === 'no') return { __error: 'refused' };
        ls('dm-open:' + id, true);
      }
      return { id: id };
    }),
    createGroup: call(true, false, function (title, users) {
      if (!consent() || q.get('newchat') === 'no') return { __error: 'refused' };
      if (!title || !Array.isArray(users) || users.length < 1 || users.length > 9) return { __error: 'invalid' };
      return { id: 'group:' + Date.now().toString(36) };
    }),
    open: call(true, false, function () {
      return null;
    }),
    share: call(true, false, function () {
      return null;
    }),
  };
  var invites = {
    send: call(true, true, function (username, payload) {
      if (JSON.stringify(payload || null).length > 1024) return { __error: 'too_large' };
      if (bus) bus.postMessage({ t: 'invite', to: username, from: me, payload: payload || null, room: mpRoom ? mpRoom.code : null });
      return null;
    }),
    onInvite: function (cb) {
      inviteListeners.push(cb);
      var pending = ls('invite-pending:' + me);
      if (pending) {
        ls('invite-pending:' + me, null);
        setTimeout(function () {
          cb(pending);
        }, 50);
      }
      return function () {};
    },
  };

  // ---- pw.mp relay rooms (between tabs) ----
  var mpRoom = null;
  var mpListeners = { message: [], members: [], close: [] };
  function mpEmit(kind, data) {
    mpListeners[kind].forEach(function (cb) {
      cb(data);
    });
  }
  function mpSelf() {
    var host = !!mpRoom && mpRoom.host === me;
    return { id: host ? 'm1' : 'm2', username: me, displayName: signedIn ? personas[me].displayName : 'Guest', host: host, connected: true };
  }
  function mpHostId() {
    return mpRoom && mpRoom.host ? 'm1' : null;
  }
  var mp = {
    create: call(true, true, function (opts) {
      var abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      var code = '';
      while (code.length < 6) code += abc[Math.floor(Math.random() * abc.length)];
      mpRoom = { code: code, members: [], host: me, max: (opts && opts.max) || 2 };
      mpRoom.members = [mpSelf()];
      ls('mp-room:' + code, true);
      if (bus) bus.postMessage({ t: 'mp-open', code: code, host: me });
      return { code: code, mode: 'default', model: 'relay', private: true, max: mpRoom.max, data: null, me: mpSelf().id, members: mpRoom.members };
    }),
    join: call(true, true, function (code) {
      if (!ls('mp-room:' + code)) return { __error: 'not_found' };
      mpRoom = { code: code, members: [mpSelf()], host: null, max: 2 };
      if (bus) bus.postMessage({ t: 'mp-join', code: code, who: mpSelf() });
      return { code: code, mode: 'default', model: 'relay', private: true, max: 2, data: null, me: mpSelf().id, members: mpRoom.members };
    }),
    leave: call(true, false, function () {
      if (mpRoom && bus) bus.postMessage({ t: 'mp-leave', code: mpRoom.code, who: me });
      mpRoom = null;
      return null;
    }),
    close: call(true, false, function () {
      if (mpRoom) ls('mp-room:' + mpRoom.code, null);
      if (mpRoom && bus) bus.postMessage({ t: 'mp-close', code: mpRoom.code });
      mpRoom = null;
      return null;
    }),
    send: call(true, false, function (data, opts) {
      if (!mpRoom) return { __error: 'invalid' };
      // Over the size or 30 a second, the server drops the message without an error.
      if (JSON.stringify(data).length > 16 * 1024 || !rate('mp', 30, 1000)) return null;
      if (bus) bus.postMessage({ t: 'mp-msg', code: mpRoom.code, from: mpSelf(), to: opts && opts.to, data: data });
      return null;
    }),
    members: function () {
      return mpRoom ? mpRoom.members : [];
    },
    me: function () {
      return mpRoom ? mpSelf().id : null;
    },
    isHost: function () {
      return !!mpRoom && mpRoom.host === me;
    },
    time: function () {
      return Date.now();
    },
    onMessage: function (cb) {
      mpListeners.message.push(cb);
      return function () {};
    },
    onMembers: function (cb) {
      mpListeners.members.push(cb);
      return function () {};
    },
    onClose: function (cb) {
      mpListeners.close.push(cb);
      return function () {};
    },
    onState: function () {
      return function () {};
    },
    onInputs: function () {
      return function () {};
    },
    onConnection: function () {
      return function () {};
    },
  };

  if (bus) {
    bus.onmessage = function (ev) {
      var m = ev.data || {};
      if (m.t === 'chat' && m.conversation.indexOf(me) >= 0 && m.message.from.username !== me) {
        chatListeners.forEach(function (cb) {
          cb({ conversation: m.conversation, message: Object.assign({}, m.message, { mine: false }) });
        });
      } else if (m.t === 'invite' && m.to === me) {
        var inv = { from: { username: m.from, displayName: personas[m.from] ? personas[m.from].displayName : m.from }, payload: m.payload, room: m.room };
        if (inviteListeners.length)
          inviteListeners.forEach(function (cb) {
            cb(inv);
          });
        else ls('invite-pending:' + me, inv);
      } else if (mpRoom && m.code === mpRoom.code) {
        if (m.t === 'mp-join' && m.who.username !== me) {
          mpRoom.members = mpRoom.members.concat([m.who]);
          bus.postMessage({ t: 'mp-hello', code: mpRoom.code, who: mpSelf(), host: mpRoom.host });
          mpEmit('members', { me: mpSelf().id, host: mpHostId(), members: mpRoom.members });
        } else if (m.t === 'mp-hello' && m.who.username !== me) {
          if (!mpRoom.members.some(function (x) { return x.username === m.who.username; })) mpRoom.members = mpRoom.members.concat([m.who]);
          if (m.host) mpRoom.host = m.host;
          mpEmit('members', { me: mpSelf().id, host: mpHostId(), members: mpRoom.members });
        } else if (m.t === 'mp-leave') {
          mpRoom.members = mpRoom.members.filter(function (x) { return x.username !== m.who; });
          mpEmit('members', { me: mpSelf().id, host: mpHostId(), members: mpRoom.members });
        } else if (m.t === 'mp-close') {
          mpRoom = null;
          mpEmit('close', { reason: 'closed', kicked: false });
        } else if (m.t === 'mp-msg' && m.from.username !== me && (!m.to || m.to === mpSelf().id)) {
          mpEmit('message', { from: m.from.id, data: m.data });
        }
      }
    };
  }

  var api = {
    version: '2.7.1-devmock',
    ready: function () {
      return delay({ framed: framed, direct: framed && direct, signedIn: signedIn, player: player(), settings: framed ? Object.assign({}, settingsDefaults) : {} });
    },
    player: {
      get: call(false, false, player),
      onChange: function (cb) {
        playerListeners.push(cb);
        return function () {
          playerListeners = playerListeners.filter(function (x) {
            return x !== cb;
          });
        };
      },
      signIn: call(false, false, function () {
        console.info('[pw mock] signIn(): reload with ?pw=framed to be signed in');
        return null;
      }),
      openProfile: call(false, false, function () {
        return null;
      }),
    },
    saves: saves,
    leaderboards: leaderboards,
    achievements: achievements,
    stats: stats,
    settings: {
      get: call(false, false, function (key) {
        return key ? settingsDefaults[key] : Object.assign({}, settingsDefaults);
      }),
      onChange: function () {
        return function () {};
      },
    },
    support: {
      open: call(false, false, function (opts) {
        console.info('[pw mock] support.open', opts);
        return null;
      }),
    },
    friends: friends,
    presence: {
      set: call(true, false, function () {
        return null;
      }),
      clear: call(true, false, function () {
        return null;
      }),
    },
    chat: chat,
    invites: invites,
    mp: mp,
  };
  // Test hooks, not part of the real SDK: simulate the launcher reporting a player change.
  api.__mock = {
    switchPlayer: function (username) {
      if (username) {
        me = username;
        signedIn = true;
      } else signedIn = false;
      var p = player();
      playerListeners.forEach(function (cb) {
        cb(p);
      });
    },
  };
  window.Patchwork = api;
  console.info('[pw mock] mode=' + mode + ' as=' + (signedIn ? me : '(signed out)'));
})();
