import type { ReactNode } from 'react';

/** What an empty list shows: what goes here, and a button that starts it. */
export function EmptyState({
  icon,
  title,
  children,
  action,
  onAction,
}: {
  icon: string;
  title: string;
  children: ReactNode;
  action?: string;
  onAction?: () => void;
}) {
  return (
    <div className="empty-state">
      <span className="ei" aria-hidden="true">
        {icon}
      </span>
      <b>{title}</b>
      <p>{children}</p>
      {action && (
        <button className="btn pri" onClick={onAction}>
          {action}
        </button>
      )}
    </div>
  );
}
