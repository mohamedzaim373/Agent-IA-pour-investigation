# SOC Investigator — interface de l'analyste

Interface web de l'agent IA d'investigation d'incidents cyber. Elle est construite dans `../app/static/`
et servie par le service FastAPI (`uvicorn app.api:app`) : interface à la racine, API sous `/api`.

```bash
npm ci
npm run dev        # http://localhost:5173 ; /api relayé vers http://localhost:8000 (API_TARGET pour changer)
npm run build      # typage TypeScript puis construction dans ../app/static/
npm test           # tests unitaires (vérification locale de la chaîne d'audit, comparée à Python)
```

| Dossier | Contenu |
|---|---|
| `src/routes/` | écrans (routage par fichiers TanStack Router ; `routeTree.gen.ts` est généré) |
| `src/components/app/` | coquille, badges, tiroir de preuve, boîtes de dialogue |
| `src/components/investigation/` | onglets de l'investigation (direct, observables, chronologie, ATT&CK, rapport, traçabilité) |
| `src/components/ui/` | composants shadcn/ui (Radix) |
| `src/lib/backend.ts` | adaptateur de l'API : traduction des réponses du service vers `src/types/api.ts` |
| `src/lib/queries.ts`, `src/lib/events.ts` | cache React Query et suivi temps réel d'une investigation |
| `src/lib/audit-chain.ts` | recalcul de la chaîne d'audit dans le navigateur |
| `e2e/parcours-analyste.cjs` | parcours complet dans Chromium (lancé par `../scripts/run_e2e.sh`) |

Correspondance écrans ↔ routes : [../docs/interface.md](../docs/interface.md).
