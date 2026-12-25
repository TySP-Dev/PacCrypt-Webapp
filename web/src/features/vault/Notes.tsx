import { memo, useEffect, useRef, useState } from 'react';
import { clearOpen, peekOpen } from './open';
import { EmptyState } from '../../components/EmptyState';
import { HoldButton } from '../../components/HoldButton';
import { deleteItem, putItem, useProfile, type Item } from '../../account/profile';

/** Secure notes and snippets: plain text only (rendered as text, never HTML). */
function Editor({ item, onDone }: { item: Item | null; onDone: () => void }) {
  const title = useRef<HTMLInputElement | null>(null);
  const body = useRef<HTMLTextAreaElement | null>(null);
  const tags = useRef<HTMLInputElement | null>(null);
  const save = async () => {
    const t = title.current?.value.trim() || 'Untitled';
    await putItem('notes', {
      ...(item ? { id: item.id, created: item.created } : {}),
      title: t.slice(0, 120),
      body: (body.current?.value ?? '').slice(0, 50_000),
      tags: (tags.current?.value ?? '')
        .split(',')
        .map((x) => x.trim().toLowerCase())
        .filter(Boolean)
        .slice(0, 8),
      snippet: !!item?.snippet || (tags.current?.value ?? '').includes('snippet'),
    });
    onDone();
  };
  return (
    <div className="sub" style={{ padding: 12, marginBottom: 10 }} id="noteEditor">
      <input
        ref={title}
        className="field"
        id="noteTitle"
        placeholder="Title"
        aria-label="Title"
        defaultValue={String(item?.title ?? '')}
      />
      <textarea
        ref={body}
        className="field"
        id="noteBody"
        rows={8}
        style={{ marginTop: 8, fontFamily: 'inherit' }}
        placeholder="Write anything. It's encrypted before it's saved."
        aria-label="Note"
        defaultValue={String(item?.body ?? '')}
      />
      <input
        ref={tags}
        className="field"
        style={{ marginTop: 8 }}
        placeholder="Tags, comma separated (snippet, jam…)"
        aria-label="Tags"
        defaultValue={Array.isArray(item?.tags) ? (item.tags as string[]).join(', ') : ''}
      />
      <div className="row" style={{ marginTop: 10 }}>
        <button className="btn pri sm" id="noteSave" onClick={() => void save()}>
          Save
        </button>
        <button className="btn ghost sm" onClick={onDone}>
          Cancel
        </button>
        {item && (
          <HoldButton
            className="btn sm danger"
            label="Delete note"
            onHeld={() => {
              void deleteItem('notes', item.id);
              onDone();
            }}
          >
            Delete
          </HoldButton>
        )}
      </div>
    </div>
  );
}

export const NoteCard = memo(function NoteCard({ n, onOpen }: { n: Item; onOpen: (n: Item) => void }) {
  return (
    <button className="note" onClick={() => onOpen(n)}>
      <b>{String(n.title ?? 'Untitled')}</b>
      {String(n.body ?? '').slice(0, 90)}
      {Array.isArray(n.tags) && n.tags.length > 0 && (
        <div className="tags">
          {(n.tags as string[]).map((t) => (
            <span key={t} className="tag">
              {t}
            </span>
          ))}
        </div>
      )}
    </button>
  );
});

export function Notes() {
  const notes = useProfile((s) => s.items.notes);
  const [editing, setEditing] = useState<Item | 'new' | null>(
    () => notes.find((n) => n.id === peekOpen()) ?? null,
  );
  useEffect(() => {
    clearOpen();
  }, []);
  const [tag, setTag] = useState<string | null>(null);
  const tags = [...new Set(notes.flatMap((n) => (Array.isArray(n.tags) ? (n.tags as string[]) : [])))].sort();
  const items = notes.filter((n) => !tag || (Array.isArray(n.tags) && (n.tags as string[]).includes(tag)));
  return (
    <div className="glass card m">
      <div className="hdr">
        <h3 style={{ color: 'var(--magenta)' }}>Secure notes</h3>
        {notes.length > 0 && !editing && (
          <button className="pill" id="noteNew" onClick={() => setEditing('new')}>
            + New
          </button>
        )}
      </div>
      {tags.length > 0 && (
        <div className="row wrap" style={{ gap: 6, marginBottom: 10 }}>
          {tags.map((t) => (
            <button
              key={t}
              className={`tag${tag === t ? ' on' : ''}`}
              aria-pressed={tag === t}
              onClick={() => setTag(tag === t ? null : t)}
            >
              {t}
            </button>
          ))}
        </div>
      )}
      {editing && (
        <Editor
          key={editing === 'new' ? 'new' : editing.id}
          item={editing === 'new' ? null : editing}
          onDone={() => setEditing(null)}
        />
      )}
      {!notes.length && !editing && (
        <EmptyState
          icon="note"
          title="No notes yet"
          action="+ Write a note"
          onAction={() => setEditing('new')}
        >
          Keep server details, snippets or anything else here. Only you can read them.
        </EmptyState>
      )}
      <div className="notes" id="notes">
        {items.map((n) => (
          <NoteCard key={n.id} n={n} onOpen={setEditing} />
        ))}
      </div>
    </div>
  );
}
