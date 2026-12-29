# Mettre Tayyib en ligne
1. Mets ce dossier sur GitHub, puis importe-le sur vercel.com (preset « Other »).
2. Dans Vercel > Storage, ajoute Upstash Redis et relie-le au projet.
3. Variables d’environnement (pour un simple test, GEMINI_API_KEY suffit et l’étape 2 peut attendre ; les quotas et paiements exigent Upstash) :
   - GEMINI_API_KEY (Google AI Studio ; sans facturation pour tes tests ; facturation obligatoire avant d’ouvrir le site à des utilisateurs en Europe)
   - GEMINI_SEARCH=1 (seulement avec la facturation : active la recherche Google)
   - SESSION_SECRET (longue chaîne aléatoire), CONTACT_EMAIL, SITE_URL (https://ton-site.vercel.app)
   - Pour les paiements : STRIPE_SECRET_KEY, STRIPE_PRICE_50, STRIPE_PRICE_100
4. Redéploie.

## Paiements (Stripe)
Crée deux prix mensuels (12,99 € et 19,80 €), copie leurs identifiants price_…, puis active le portail client avec changement de formule et résiliation. Teste avec les clés de test.

## Avant d’encaisser
Vercel Pro (le plan Hobby interdit l’usage commercial), un statut (ex. micro-entreprise), mentions légales et CGV (service réservé aux 18 ans et plus, condition de Google), politique de confidentialité complétée.
