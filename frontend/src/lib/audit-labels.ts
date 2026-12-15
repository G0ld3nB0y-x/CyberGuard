import type { Locale } from "./i18n";

const L: Record<string, [string, string]> = {
  "organization.created": ["Organisation créée", "Organization created"],
  "organization.updated": ["Organisation modifiée", "Organization updated"],
  "member.invited": ["Membre invité", "Member invited"],
  "member.joined": ["Membre arrivé", "Member joined"],
  "member.removed": ["Membre retiré", "Member removed"],
  "member.left": ["Membre parti", "Member left"],
  "asset.created": ["Actif ajouté", "Asset added"],
  "asset.updated": ["Actif modifié", "Asset updated"],
  "asset.deleted": ["Actif supprimé", "Asset deleted"],
  "asset.verification_requested": ["Vérification demandée", "Verification requested"],
  "asset.verified": ["Propriété vérifiée", "Ownership verified"],
  "asset.verification_failed": ["Vérification échouée", "Verification failed"],
  "asset.manual_authorization": ["Autorisation manuelle enregistrée", "Manual authorization recorded"],
  "asset.authorization_revoked": ["Autorisation révoquée", "Authorization revoked"],
  "member.role_changed": ["Rôle modifié", "Role changed"],
};

export const auditLabel = (action: string, locale: Locale) => L[action]?.[locale === "fr" ? 0 : 1] ?? action;
