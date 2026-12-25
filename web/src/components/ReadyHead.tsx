import type { ReactNode } from 'react';
import { Pix } from './Pix';

/** The green check, a line, and pills: something finished. */
export function ReadyHead({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="row">
      <span className="tick" aria-hidden="true">
        <Pix id="check" size={24} />
      </span>
      <div className="grow state">
        <b role="status">{title}</b>
        <div className="row wrap">{children}</div>
      </div>
    </div>
  );
}
