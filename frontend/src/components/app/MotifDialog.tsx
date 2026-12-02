import { useEffect, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

/**
 * Boîte de dialogue à texte obligatoire (motif d'approbation, de refus,
 * d'invalidation, piste imposée). Le texte est journalisé côté serveur.
 */
export function MotifDialog({
  open, onOpenChange, title, description, label = "Motif", placeholder, confirmLabel, destructive, pending, onConfirm, children,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: string;
  description?: ReactNode;
  label?: string;
  placeholder?: string;
  confirmLabel: string;
  destructive?: boolean;
  pending?: boolean;
  onConfirm: (text: string) => void;
  children?: ReactNode;
}) {
  const [text, setText] = useState("");
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    if (open) {
      setText("");
      setTouched(false);
    }
  }, [open]);
  const invalid = text.trim().length < 3;
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description ? <DialogDescription>{description}</DialogDescription> : null}
        </DialogHeader>
        {children}
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            setTouched(true);
            if (!invalid) onConfirm(text.trim());
          }}
        >
          <Label htmlFor="motif">
            {label} <span className="text-attaque-fg">*</span>
          </Label>
          <Textarea
            id="motif"
            value={text}
            onChange={(e) => setText(e.target.value)}
            onBlur={() => setTouched(true)}
            placeholder={placeholder}
            rows={3}
            aria-invalid={touched && invalid}
            autoFocus
          />
          {touched && invalid ? <p className="text-xs text-attaque-fg">Ce champ est obligatoire (3 caractères minimum).</p> : null}
          <DialogFooter className="pt-2">
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
              Annuler
            </Button>
            <Button type="submit" variant={destructive ? "destructive" : "default"} disabled={pending}>
              {confirmLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
