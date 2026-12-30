import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { describeError } from '../../../crypto/rpc';
import { Pix } from '../../../components/Pix';
import { toast } from '../../../state/toasts';
import { nameOf } from './networks';
import { loadOlder, useChat, type ChatMsg } from './service';

const NO_MSGS: ChatMsg[] = [];
/** This close to the end still counts as being at the end. */
const NEAR = 40;

const dayOf = (at: number) => new Date(at).toDateString();
function dayName(at: number): string {
  const now = new Date();
  if (dayOf(at) === now.toDateString()) return 'Today';
  if (dayOf(at) === new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).toDateString())
    return 'Yesterday';
  const d = new Date(at);
  return d.toLocaleDateString([], {
    weekday: 'short',
    month: 'short',
    day: 'numeric',
    year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric',
  });
}

/**
 * The messages with one friend, in a panel that is always the same size and scrolls inside. It
 * starts at the newest message and follows new ones, unless the player has scrolled up to read.
 */
export function Messages({ peer, render }: { peer: string; render: (m: ChatMsg) => ReactNode }) {
  const msgs = useChat((s) => s.msgs[peer] ?? NO_MSGS);
  const older = useChat((s) => !!s.older[peer]);
  const [loading, setLoading] = useState(false);
  const [unseen, setUnseen] = useState(false);
  const [more, setMore] = useState({ up: false, down: false });
  const box = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const atEnd = useRef(true);
  const lastTop = useRef(0);
  const newest = useRef<string | undefined>(undefined);
  /**
   * The lowest message on screen and where it is, to put it back when older ones load. Not the top
   * one: a page of older messages arrives one by one, some of them between the first and the rest.
   */
  const reading = useRef<{ el: Element; y: number } | null>(null);

  const top = (el: Element) =>
    el.getBoundingClientRect().top - (box.current?.getBoundingClientRect().top ?? 0);

  /** Notes where the player is: at the end or not, what they are reading, what is out of view. */
  const look = () => {
    const b = box.current;
    if (!b) return;
    const left = () => b.scrollHeight - b.clientHeight - b.scrollTop;
    // The messages can grow just before a scroll event arrives. Only moving up leaves the end.
    if (atEnd.current && left() > NEAR && b.scrollTop >= lastTop.current) b.scrollTop = b.scrollHeight;
    lastTop.current = b.scrollTop;
    const below = left();
    atEnd.current = below <= NEAR;
    if (atEnd.current) setUnseen(false);
    const el = Array.from(b.querySelectorAll('.bub'))
      .reverse()
      .find((e) => top(e) < b.clientHeight);
    reading.current = el ? { el, y: top(el) } : null;
    const next = { up: b.scrollTop > 4, down: below > 4 };
    setMore((m) => (m.up === next.up && m.down === next.down ? m : next));
  };
  const toEnd = () => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
    look();
  };

  useLayoutEffect(() => {
    const b = box.current;
    if (!b) return;
    const end = msgs.at(-1);
    const isNew = end?.id !== newest.current;
    newest.current = end?.id;
    const at = reading.current;
    // What you just sent is always shown.
    const follow = atEnd.current || (isNew && !!end?.mine);
    if (follow) b.scrollTop = b.scrollHeight;
    else if (at?.el.isConnected) b.scrollTop += top(at.el) - at.y;
    if (!follow && isNew) setUnseen(true);
    look();
    // Scrolling snaps to whole pixels. Measuring again each time would add that up over a page.
    if (!follow && at?.el.isConnected) reading.current = at;
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `look` only reads refs
  }, [msgs]);

  useEffect(() => {
    // A message can grow after it is drawn (a transfer's progress, a QR code).
    const watch = new ResizeObserver(() => {
      if (atEnd.current && box.current) box.current.scrollTop = box.current.scrollHeight;
      look();
    });
    if (list.current) watch.observe(list.current);
    if (box.current) watch.observe(box.current);
    return () => watch.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `look` only reads refs
  }, []);

  return (
    <div className="chatbox" data-up={more.up || undefined} data-down={more.down || undefined}>
      <div
        className="bubbles"
        id="bubbles"
        ref={box}
        role="log"
        aria-label={`Messages with @${nameOf(peer)}`}
        tabIndex={0}
        onScroll={look}
      >
        <div className="msglist" ref={list}>
          {older && (
            <button
              className="pill older"
              id="chatOlder"
              disabled={loading}
              onClick={() => {
                setLoading(true);
                void loadOlder(peer)
                  .catch((e) => toast(describeError(e), { kind: 'warn', title: 'Chat Share' }))
                  .finally(() => setLoading(false));
              }}
            >
              {loading ? 'Loading…' : 'Show older messages'}
            </button>
          )}
          {msgs.length === 0 && (
            <div className="nomsgs small dim">
              <Pix id="chat" size={36} />
              No messages with @{nameOf(peer)} yet.
            </div>
          )}
          {msgs.map((m, i) => {
            const prev = msgs[i - 1];
            const newDay = !prev || dayOf(prev.at) !== dayOf(m.at);
            return (
              <div key={m.id} className={`msg${!newDay && prev.mine === m.mine ? ' same' : ''}`}>
                {newDay && (
                  <div className="day">
                    <span>{dayName(m.at)}</span>
                  </div>
                )}
                {render(m)}
              </div>
            );
          })}
        </div>
      </div>
      {unseen && (
        <button className="pill newmsgs" id="chatNew" onClick={toEnd}>
          <Pix id="down" /> New messages
        </button>
      )}
    </div>
  );
}
