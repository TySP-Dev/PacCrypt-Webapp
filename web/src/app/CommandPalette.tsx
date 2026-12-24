import { useEffect, useMemo, useRef, useState } from 'react';
import { useNav } from '../state/nav';
import type { Command } from './commands';
import { Icon } from './Sprite';
import { Pix } from '../components/Pix';

/** CommandK: ⌘K / Ctrl+K palette. Arrow keys move, Enter runs, Esc closes. */
export function CommandPalette({ commands }: { commands: Command[] }) {
  const { paletteOpen, setPalette } = useNav();
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return commands.filter(
      (c) =>
        (c.when ? c.when() : true) &&
        (!s || c.name.toLowerCase().includes(s) || c.group.toLowerCase().includes(s)),
    );
  }, [q, commands]);

  useEffect(() => {
    if (paletteOpen) {
      setQ('');
      setSel(0);
      input.current?.focus();
    }
  }, [paletteOpen]);

  useEffect(() => {
    list.current?.querySelector('.sel')?.scrollIntoView?.({ block: 'nearest' });
  }, [sel]);

  if (!paletteOpen) return null;
  const close = () => setPalette(false);
  const run = (c: Command | undefined) => {
    if (!c) return;
    close();
    c.run();
  };
  return (
    <div className="cmdk on" onMouseDown={(e) => e.target === e.currentTarget && close()}>
      <div
        className="cmdbox"
        role="dialog"
        aria-label="Command palette"
        aria-modal="true"
        data-rui="CommandK"
      >
        <div className="cmdin">
          <Icon id="search" />
          <input
            ref={input}
            id="cmdIn"
            value={q}
            placeholder="Type a command or search…"
            aria-label="Command"
            autoComplete="off"
            role="combobox"
            aria-expanded="true"
            aria-controls="cmdList"
            onChange={(e) => {
              setQ(e.target.value);
              setSel(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') close();
              else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setSel((s) => Math.min(rows.length - 1, s + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setSel((s) => Math.max(0, s - 1));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                run(rows[sel]);
              }
            }}
          />
          <kbd>ESC</kbd>
        </div>
        <ul className="cmdlist" id="cmdList" role="listbox" ref={list}>
          {rows.length === 0 && <li className="cg">No matches</li>}
          {rows.map((c, i) => {
            const head = i === 0 || rows[i - 1]!.group !== c.group ? <li className="cg">{c.group}</li> : null;
            return (
              <FragmentRow key={c.group + c.name} head={head}>
                <li
                  className={`ci ${i === sel ? 'sel' : ''}`}
                  role="option"
                  aria-selected={i === sel}
                  onMouseEnter={() => setSel(i)}
                  onClick={() => run(c)}
                >
                  <span className="ce">
                    <Pix id={c.icon} size={24} />
                  </span>
                  <span>{c.name}</span>
                  {c.key && <kbd>{c.key}</kbd>}
                </li>
              </FragmentRow>
            );
          })}
        </ul>
        <div className="cmdfoot">
          <span>↑↓ move</span>
          <span>↵ run</span>
          <span>esc close</span>
          <span style={{ marginLeft: 'auto', color: 'var(--yellow)' }}>PACCRYPT</span>
        </div>
      </div>
    </div>
  );
}

function FragmentRow({ head, children }: { head: React.ReactNode; children: React.ReactNode }) {
  return (
    <>
      {head}
      {children}
    </>
  );
}
