import type { Segment, Signal } from "../api/types";
import { SEGMENT_TEXT, signalText } from "../lib/labels";

interface Props {
  signals: Signal[] | undefined;
  segment: Segment;
  onCancel?: (signal: Signal) => void;
  onRestore?: (signal: Signal) => void;
}

/** Most recent first; a cancelled signal stays visible, struck through. */
export function SignalFeed({ signals, segment, onCancel, onRestore }: Props) {
  if (!signals?.length) return <p className="mut small">Aucun signal pour ce service.</p>;
  return (
    <div className="feed">
      {[...signals].reverse().map((s) => (
        <div key={s.id} className="ev" style={s.cancelled_at ? { opacity: 0.6 } : undefined}>
          <span className="t">{s.at}</span>
          <div>
            <b style={s.cancelled_at ? { textDecoration: "line-through" } : undefined}>
              {signalText(s, segment)}
            </b>
            {s.cancelled_at && (
              <div className="small" style={{ color: "var(--r)", fontWeight: 700 }}>
                {SEGMENT_TEXT[segment].cancel} à {s.cancelled_at}
              </div>
            )}
            {s.note && <div className="mut small">{s.note}</div>}
          </div>
          {s.cancelled_at
            ? onRestore && (
                <button type="button" className="btn l s act" onClick={() => onRestore(s)}>
                  Rétablir
                </button>
              )
            : onCancel && (
                <button type="button" className="btn l s act" onClick={() => onCancel(s)}>
                  Annuler
                </button>
              )}
        </div>
      ))}
    </div>
  );
}
