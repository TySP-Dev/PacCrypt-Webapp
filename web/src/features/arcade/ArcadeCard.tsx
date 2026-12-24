import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { describePwError, pw, toPwError } from '../../patchwork/pw';
import type { PwScoreRow } from '../../patchwork/types';
import { isMember, usePlatform } from '../../patchwork/store';
import { useSettings } from '../../state/settings';
import { BarsLoader } from '../../components/rui/effects';
import { Pix } from '../../components/Pix';

const BitHeist = lazy(() => import('./BitHeist'));

/** Board id kept from the original plan; the game itself is PacCrypt's own Bit Heist. */
export const BOARD = 'pacman-high-score';
const BEST_KEY = 'paccrypt:arcade:best';

export function ArcadeCard() {
  const enabled = useSettings((s) => s.settings.enablePacman);
  const member = usePlatform((s) => isMember(s));
  const me = usePlatform((s) => s.player.username);
  const [playing, setPlaying] = useState(false);
  const [rows, setRows] = useState<PwScoreRow[] | null>(null);
  const [mine, setMine] = useState<PwScoreRow | null>(null);
  const [boardErr, setBoardErr] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);
  const [localBest, setLocalBest] = useState(() => Number(localStorage.getItem(BEST_KEY) || 0));

  const load = useCallback(async () => {
    try {
      const top = await pw((s) => s.leaderboards.top(BOARD, { limit: 10 }));
      setRows(top.scores);
      setBoardErr(null);
      if (member) {
        const around = await pw((s) => s.leaderboards.around(BOARD, { range: 0 })).catch(() => null);
        setMine(around?.me ?? null);
      }
    } catch (e) {
      setRows(null);
      setBoardErr(describePwError(toPwError(e).code));
    }
  }, [member]);

  useEffect(() => {
    if (enabled) void load();
  }, [enabled, load]);

  const onOver = useCallback(
    async (score: number, level: number) => {
      if (score > localBest) {
        localStorage.setItem(BEST_KEY, String(score));
        setLocalBest(score);
      }
      if (!score) return setResult('No score this run.');
      if (!member)
        return setResult(
          `You scored ${score.toLocaleString()} (level ${level}). Sign in to Patchwork to post scores.`,
        );
      setResult(`Posting ${score.toLocaleString()}…`);
      try {
        const r = await pw((s) => s.leaderboards.submitScore(BOARD, score));
        setResult(
          r.improved
            ? `New best: ${r.best.toLocaleString()}! You're #${r.rank} on the board.`
            : `You scored ${score.toLocaleString()}. Your best is still ${r.best.toLocaleString()} (#${r.rank}).`,
        );
        void load();
      } catch (e) {
        setResult(
          `You scored ${score.toLocaleString()}, but it wasn't posted: ${describePwError(toPwError(e).code)}`,
        );
      }
    },
    [localBest, member, load],
  );

  if (!enabled)
    return (
      <div className="glass card y" id="t-arcade">
        <div className="hdr">
          <h3 style={{ color: 'var(--yellow)' }}>Arcade</h3>
        </div>
        <p className="small dim" id="arcOff">
          The arcade is turned off for this game.
        </p>
      </div>
    );

  return (
    <div className="glass card y" id="t-arcade">
      <div className="hdr">
        <div>
          <h3 style={{ color: 'var(--yellow)' }}>Arcade · Bit Heist</h3>
          <div className="tiny dim" style={{ marginTop: 4 }}>
            Grab every bit in the vault. Glitches guard it. A decryptor <Pix id="decryptor" /> turns them for
            a few seconds.
          </div>
        </div>
        {!playing && (
          <button
            className="btn sm y"
            id="arcPlay"
            onClick={() => {
              setResult(null);
              setPlaying(true);
            }}
          >
            <Pix id="right" /> Play
          </button>
        )}
      </div>

      {playing && (
        <Suspense fallback={<BarsLoader label="Loading the arcade" />}>
          <BitHeist onOver={(s, l) => void onOver(s, l)} />
        </Suspense>
      )}
      {result && (
        <div className="explain" id="arcResult" role="status">
          <span>
            <Pix id="trophy" size={24} />
          </span>
          <div>{result}</div>
        </div>
      )}

      <div className="sub" style={{ padding: 14, marginTop: 14 }} id="arcBoard">
        <div className="row between" style={{ marginBottom: 8 }}>
          <b>High scores</b>
          <span className="tiny dim">
            {localBest ? `Your best here: ${localBest.toLocaleString()}` : 'No local best yet'}
          </span>
        </div>
        {boardErr ? (
          <div className="small dim">{boardErr}</div>
        ) : !rows ? (
          <div className="small dim">Loading…</div>
        ) : rows.length === 0 ? (
          <div className="small dim">No scores yet. Be the first.</div>
        ) : (
          <ol
            className="lb"
            style={{ margin: 0, paddingLeft: 0, listStyle: 'none', display: 'grid', gap: 4 }}
          >
            {rows.map((r) => (
              <li
                key={`${r.rank}-${r.username}`}
                data-user={r.username}
                className="row between small"
                style={{
                  fontWeight: r.username === me ? 900 : 600,
                  color: r.username === me ? 'var(--yellow)' : undefined,
                }}
              >
                <span>
                  <span className="dim" style={{ display: 'inline-block', width: '2.2em' }}>
                    #{r.rank}
                  </span>
                  @{r.username}
                </span>
                <span className="mono">{r.score.toLocaleString()}</span>
              </li>
            ))}
          </ol>
        )}
        {mine && !rows?.some((r) => r.username === me) && (
          <div className="small" style={{ marginTop: 8, color: 'var(--yellow)' }}>
            You: #{mine.rank} · {mine.score.toLocaleString()}
          </div>
        )}
      </div>
    </div>
  );
}
