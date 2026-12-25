import { useState } from 'react';
import { pickFiles } from '../app/download';
import { Pix, type IconName } from './Pix';

/** Dropped files. A folder looks like a file here but can't be read, so it is left out. */
function dropped(d: DataTransfer): File[] {
  const items = Array.from(d.items ?? []).filter((i) => i.kind === 'file');
  if (!items.length) return Array.from(d.files);
  return items
    .filter((i) => !i.webkitGetAsEntry?.()?.isDirectory)
    .map((i) => i.getAsFile())
    .filter((f) => f !== null);
}

/** Where files are dropped or chosen. `slim` once there are some, so the list has the attention. */
export function FileDrop({
  id,
  icon,
  title,
  hint,
  slim,
  accept,
  single,
  disabled,
  onFiles,
}: {
  id: string;
  icon: IconName;
  title: string;
  hint?: string;
  slim?: boolean;
  accept?: string;
  single?: boolean;
  disabled?: boolean;
  onFiles: (files: File[]) => void;
}) {
  const [over, setOver] = useState(false);
  const take = (files: File[]) => {
    if (files.length) onFiles(single ? files.slice(0, 1) : files);
  };
  return (
    <button
      className={`drop${slim ? ' slim' : ''}${over ? ' over' : ''}`}
      id={id}
      disabled={disabled}
      onClick={() => void pickFiles(accept, !single).then(take)}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        if (!disabled) take(dropped(e.dataTransfer));
      }}
    >
      <span className="e">
        <Pix id={icon} size={slim ? 12 : 24} />
      </span>
      <b>{over ? 'Drop to add' : title}</b>
      {hint && !slim && <span className="tiny">{hint}</span>}
    </button>
  );
}
