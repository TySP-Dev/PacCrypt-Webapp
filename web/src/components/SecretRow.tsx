import { useEffect, useRef, useState, type ReactNode } from 'react';
import { copyText } from '../app/clipboard';
import { describeError } from '../crypto/rpc';
import { toast } from '../state/toasts';

/** Something to read and copy: a username, a link, a network name. */
export function ValueRow({
  id,
  label,
  value,
  copied,
  action,
  wide,
}: {
  id?: string;
  label: string;
  value: string;
  /** What the message says after copying. Without it there is no Copy button. */
  copied?: string;
  /** Another button in place of Copy. */
  action?: ReactNode;
  /** Takes the whole row. */
  wide?: boolean;
}) {
  return (
    <div className={wide ? 'cred wide' : 'cred'}>
      <span className="k">{label}</span>
      <span className="v" id={id} data-tip={value || undefined}>
        {value || <span className="dim">None</span>}
      </span>
      {value && copied && (
        <button
          className="btn sm"
          aria-label={`Copy ${label.toLowerCase()}`}
          onClick={() => void copyText(value, { label: copied })}
        >
          Copy
        </button>
      )}
      {action}
    </div>
  );
}

/** A secret with Show and Copy. It is only fetched when asked for, and hides itself again. */
export function SecretRow({
  label,
  has = true,
  load,
  copied,
}: {
  label: string;
  has?: boolean;
  load: () => Promise<string>;
  copied: string;
}) {
  const [shown, setShown] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const what = label.toLowerCase();
  const get = (use: (secret: string) => void) =>
    void load().then(use, (e) => toast(describeError(e), { kind: 'warn' }));
  const toggle = () => {
    clearTimeout(timer.current);
    if (shown !== null) return setShown(null);
    get((s) => {
      setShown(s);
      timer.current = setTimeout(() => setShown(null), 15_000);
    });
  };
  return (
    <div className="cred">
      <span className="k">{label}</span>
      <span
        className={shown === null ? 'v' : 'v shown'}
        data-pw={what}
        tabIndex={shown === null ? undefined : 0}
      >
        {has ? (shown ?? '••••••••') : <span className="dim">None</span>}
      </span>
      {has && (
        <>
          <button
            className="linkish"
            onClick={toggle}
            aria-label={`${shown !== null ? 'Hide' : 'Show'} ${what}`}
          >
            {shown !== null ? 'Hide' : 'Show'}
          </button>
          <button
            className="btn sm"
            aria-label={`Copy ${what}`}
            onClick={() => get((s) => void copyText(s, { label: copied, clearAfterMs: 30_000 }))}
          >
            Copy
          </button>
        </>
      )}
    </div>
  );
}
