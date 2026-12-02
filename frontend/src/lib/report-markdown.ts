/** Téléchargement d'un texte (rapport Markdown rendu par le serveur, GET /api/investigations/{id}/report.md). */
export function downloadText(filename: string, content: string, type = "text/markdown;charset=utf-8") {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
