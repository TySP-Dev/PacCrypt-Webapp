import type { ReactNode } from 'react';
import { Pix } from './Pix';
import type { PixName } from './pix-art';

/** What an empty list shows: what goes here, and a button that starts it. */
export function EmptyState({
  icon,
  title,
  children,
  action,
  onAction,
  extra,
}: {
  icon: PixName;
  title: string;
  children: ReactNode;
  action?: string;
  onAction?: () => void;
  /** A second, quieter button. */
  extra?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <span className="ei" aria-hidden="true">
        <Pix id={icon} size={36} />
      </span>
      <b>{title}</b>
      <p>{children}</p>
      {action && (
        <button className="btn pri" onClick={onAction}>
          {action}
        </button>
      )}
      {extra}
    </div>
  );
}
