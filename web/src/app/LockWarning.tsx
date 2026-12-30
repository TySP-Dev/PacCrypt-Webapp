import { useEffect, useState } from 'react';
import { useLockWarning } from '../account/autolock';

/** Says that PacCrypt is about to lock. Pressing anything, not only the button, keeps it open. */
export function LockWarning() {
  const at = useLockWarning((s) => s.at);
  return at ? <Count at={at} /> : null;
}

function Count({ at }: { at: number }) {
  const [left, setLeft] = useState(() => Math.ceil((at - Date.now()) / 1000));
  useEffect(() => {
    const t = setInterval(() => setLeft(Math.max(0, Math.ceil((at - Date.now()) / 1000))), 1000);
    return () => clearInterval(t);
  }, [at]);
  return (
    <div className="glass card y lockwarn" id="lockWarning">
      {/* Read out once, not every second. */}
      <p role="alert" className="small">
        PacCrypt is about to lock because nothing has happened for a while.
      </p>
      <div className="row between">
        <span aria-hidden="true">Locking in {left} s</span>
        <button className="btn pri sm" id="stayUnlocked">
          Stay unlocked
        </button>
      </div>
    </div>
  );
}
