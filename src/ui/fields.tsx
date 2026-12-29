// Labelled controls that fit a narrow screen.
import { useId, type ReactNode } from "react";

const CONTROL = "box-border w-full min-w-0 rounded-md border border-input bg-background px-2 text-sm text-foreground";

function Labelled({ id, label, hint, children }: { id: string; label: string; hint?: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <label htmlFor={id} className="text-xs text-muted-foreground">
        {label}
      </label>
      {children}
      {hint === undefined ? null : <span className="text-xs text-muted-foreground">{hint}</span>}
    </div>
  );
}

interface FieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: string;
  placeholder?: string;
}

export function Field({ label, value, onChange, hint, placeholder }: FieldProps) {
  const id = useId();
  return (
    <Labelled id={id} label={label} {...(hint === undefined ? {} : { hint })}>
      <input
        id={id}
        className={`h-9 ${CONTROL}`}
        value={value}
        placeholder={placeholder}
        autoCapitalize="none"
        autoCorrect="off"
        spellCheck={false}
        onChange={(event) => onChange(event.target.value)}
      />
    </Labelled>
  );
}

export function Choice({
  label,
  value,
  onChange,
  options,
  hint,
}: FieldProps & { options: readonly (string | readonly [value: string, text: string])[] }) {
  const id = useId();
  return (
    <Labelled id={id} label={label} {...(hint === undefined ? {} : { hint })}>
      <select id={id} className={`h-9 ${CONTROL}`} value={value} onChange={(event) => onChange(event.target.value)}>
        {options.map((option) => {
          const [key, text] = typeof option === "string" ? [option, option] : option;
          return (
            <option key={key} value={key}>
              {text}
            </option>
          );
        })}
      </select>
    </Labelled>
  );
}

export function Json({ label, value, onChange, hint }: FieldProps) {
  const id = useId();
  return (
    <Labelled id={id} label={label} {...(hint === undefined ? {} : { hint })}>
      <textarea
        id={id}
        className={`min-h-48 py-1 font-mono text-xs ${CONTROL}`}
        value={value}
        spellCheck={false}
        onChange={(event) => onChange(event.target.value)}
      />
    </Labelled>
  );
}
