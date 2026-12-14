# מדריך למנהל המערכת

מתחברים ב-`/login` ואז משתמשים בתפריט השמאלי של ממשק הניהול (`/admin`). כל דף ניהול מוגן ב**הרשאה**; למנהל הראשון יש את כולן.
הגדרות הדורשות הפעלה מחדש (מאזיני LDAP/RADIUS) מציינות זאת בדף עצמו.

## 1. זהות

### משתמשים (`/admin`) — `users.read`, `users.write`
יצירת משתמשים, **השבתה/הפעלה** ו**איפוס סיסמה**. השבתה או איפוס סיסמה מסיימים מיד את כל ההפעלות (sessions) והטוקנים של OIDC של המשתמש.
אי אפשר להשבית את עצמכם או את המנהל הפעיל האחרון.

**מנהלים.** הכפתורים *Make administrator* / *Remove administrator* (בדף המשתמשים, גלויים רק למנהלים) מעניקים או מסירים את דגל המנהל, הנושא את כל ההרשאות.
הרשאת `users.write` לבדה בכוונה **אינה** מספיקה לכך, ואי אפשר להוריד בדרגה את המנהל הפעיל האחרון המסומן בדגל, כך שתמיד קיים חשבון שחזור.
משתמש שהוא מנהל רק דרך קבוצה מוצג כ-"Administrator via group".

### קבוצות (`/admin/groups`) — `groups.read`, `groups.write`
קבוצות יכולות להכיל משתמשים וקבוצות אחרות (מעגלים נדחים). כל קבוצה מציגה את חבריה ואת קבוצות הבן שלה עם כפתורי *הסרה*.
החברות עוברת בירושה דרך הקינון בכל מקום (RBAC, claims, מאפייני SAML, גישת proxy, מדיניות RADIUS, LDAP).

**קבוצות מנהלים.** מנהל יכול ללחוץ על *Make members administrators* בקבוצה: חבריה, וחברי קבוצות המקוננות בתוכה, הופכים למנהלים (שימושי למיפוי קבוצת ספרייה כמו "Domain Admins" ממקור LDAP).
כדי למנוע העלאת הרשאות, רק מנהלים יכולים לשנות את החברים או הקינון של קבוצה כזו (או של כל קבוצה המקוננת בתוכה), לייעד קבוצות, או לערוך אותן דרך SCIM; `groups.write` לבדה אינה מספיקה. ביטול הייעוד מסיר את הגישה מיד.

### תפקידים ו-RBAC (`/admin/roles`) — `roles.manage`
תפקיד הוא קבוצת הרשאות המוקצית למשתמשים, קבוצות או חשבונות שירות. הרשאות הן גלובליות (למשל `users.write`) או **מוגבלות לאובייקט אחד**:

* `applications.read|write@application:<id>` — אפליקציית OIDC אחת
* `groups.read|write@group:<id>` — קבוצה אחת וקבוצות הבן שלה

בטופס התפקיד יש אזור "הרשאות מוגבלות" עם תיבת סימון לכל אובייקט. הרשאה מוגבלת לעולם אינה פועלת כגלובלית, וכתיבה אינה גוררת קריאה.
אפשר למחוק תפקידים ולבטל הקצאות.

שמות ההרשאות: `users.read/write`, `groups.read/write`, `applications.read/write`, `service-accounts.read/write`, `audit.read`,
`roles.manage`, `policies.manage`, `ldap.manage`, `radius.manage`, `tasks.manage`, `notifications.manage`, `scim.manage`,
`social.manage`, `proxy.manage`, `branding.manage`, `pki.admin`, `pki.request`, `pki.approve`, `pki.read`.

### חשבונות שירות (`/admin/service-accounts`)
זהויות מכונה עם טוקן bearer (מוצג פעם אחת) ותפקידים. *השבתה* חוסמת את הטוקן; *החלפת טוקן* מנפיקה חדש ומבטלת את הישן.
משמשים את SCIM ואת `/api/v1/whoami`.

### יומן ביקורת (`/admin/audit`) — `audit.read`
כל אירוע ניהולי ואירוע אימות. כללי התראה (בהמשך) יכולים להעביר אירועים הלאה.

## 2. אימות

### אבטחת חשבון (`/account/security`) — כל משתמש
אפליקציית TOTP עם עשרה קודי שחזור חד-פעמיים, מפתחות גישה, וקישור/ניתוק של ספקי התחברות חיצוניים (social ו-SAML).

### מדיניות אימות (`/admin/policies`) — `policies.manage`
דרישת MFA, עם גיל מקסימלי, להקשרים *login*, *oidc* או *admin*, עבור כולם, מנהלים או בעלי הרשאה. משתמשים ללא גורם שמיש נדחים.

### שחזור סיסמה
כש-SMTP מוגדר, `/login/forgot` שולח קישור חד-פעמי התקף 30 דקות (בקשה אחת לחשבון בכל שתי דקות; תשובה זהה בין אם החשבון קיים ובין אם לא).
איפוס מנתק את המשתמש מכל המקומות ולעולם אינו עוקף MFA. חשבונות המנוהלים על ידי LDAP, RADIUS, SCIM או התחברות social/SAML אינם נכללים.
ללא SMTP משתמשים ב-`nativesso admin reset-password`.

### בקרות סיכון בהתחברות
התחברות עם סיסמה בממשק הווב מוגבלת בקצב (5 כשלונות לשם משתמש+כתובת, 20 לשם משתמש, 40 לכתובת, בחלון של 15 דקות),
והתחברות מרשת שהחשבון לא השתמש בה ב-90 הימים האחרונים נרשמת ביומן הביקורת ובמידה שהמייל מוגדר נשלחת למשתמש.

## 3. NativeSSO כספק

### OpenID Connect (`/admin/applications`) — `applications.read/write` (ניתן להגבלה)
דורש `NATIVESSO_OIDC_ENABLED=true`. רושמים אפליקציות (confidential או public/PKCE), כתובות redirect מדויקות, ולכל אפליקציה: **עריכה**,
**החלפת סוד**, **מחיקה** ו**מיפוי claims** (מיפוי של `username`, `email`, `display_name`, `user_id`, `is_admin`, `groups` או ערך קבוע לכל claim שאינו שמור).
ה-scope‏ `groups` מוסיף claim בשם `groups`. הנקודות מפורטות ב-`/.well-known/openid-configuration`; אפשר לבטל טוקנים ב-`/oauth2/revoke` (RFC 7009).
לא נתמך: request objects, זרימות implicit/hybrid, רישום דינמי.

### ספק SAML 2.0 (`/admin/saml`) — `applications.read/write`
דורש `NATIVESSO_SAML_ENABLED=true`. נותנים לספקי השירות את `/saml/metadata` ורושמים כל אחד (entity ID, כתובת ACS, פורמט NameID: email/persistent).
הטענות חתומות (RSA-SHA256). לכל ספק אפשר להגדיר **כתובת התנתקות יחידה** ו**תעודה לחתימת בקשות** (אז בקשות לא חתומות או חתומות שגוי נדחות).
**החלפת תעודת חתימה:** *הכנה* (Stage) של מפתח חדש (מתפרסם לצד הנוכחי), ספקי השירות מייבאים מחדש את ה-metadata, ואז *הפעלה* (Activate); התעודה הישנה נשארת בפרסום 30 יום.

### ספק SCIM 2.0 (`/scim/v2`) — מופעל על ידי `NATIVESSO_SCIM_ENABLED=true`
מכוונים ספק זהויות (Azure AD, Okta, …) אל `https://<issuer>/scim/v2` עם טוקן של חשבון שירות שלתפקידו `users.read/write` ו-`groups.read/write`.
משתמשים וקבוצות: רשימה, קריאה, יצירה, PUT, PATCH, DELETE (DELETE של משתמש משבית אותו). אי אפשר לשנות מנהלים דרך SCIM.

### שרת LDAP/LDAPS (`/admin/ldap`) — `ldap.manage`
ספרייה וירטואלית לקריאה בלבד (`dc=…`, `ou=users`, `ou=groups`), bind פשוט ו-SASL PLAIN, תוצאות מעומדות (paged), פילטרי substring, StartTLS/LDAPS,
מאפיינים בסגנון Active Directory לבחירה (`sAMAccountName`, `userPrincipalName`, `memberOf`), **קבוצת bind** (רק חברים יכולים להתחבר)
ו**רשימה לבנה של מאפיינים לחיפוש אנונימי**. מריצים עם `nativesso ldap`; יש להפעיל מחדש לאחר שינויים.

### שרת RADIUS (`/admin/radius`, `/admin/radius/policy`, `/admin/radius/sessions`) — `radius.manage`
לקוחות לפי CIDR עם סודות לכל לקוח; PAP. משתמשים עם גורם שני מקבלים **Access-Challenge** ועליהם לענות עליו; קבוצה נדרשת לכל לקוח;
מאפייני תשובה (סטנדרטיים וספציפיים לספק) לפי לקוח/קבוצה; סשני accounting נרשמים ומוצגים. CHAP,‏ MS-CHAPv2 ו-EAP אינם נתמכים. מריצים עם `nativesso radius`.

## 4. NativeSSO כצרכן (מקורות)

| מקור | דף | הערות |
| --- | --- | --- |
| LDAP / RADIUS | `/admin/sources` | LDAP: אימות TLS, תצוגה מקדימה, סנכרון מתוזמן, אימות bind. RADIUS: PAP, משתמשי JIT, **Access-Challenge** נענה בדף ההתחברות |
| Social OIDC | `/admin/social` (`social.manage`) | כל ספק OIDC עם discovery; PKCE; ID tokens ב-RS256/ES256; יצירת חשבון אופציונלית (הגבלת דומיין דורשת מייל מאומת) |
| SAML | `/admin/saml/sources` (`social.manage`) | יוזמה מצד ה-SP; אימות קפדני של תגובות; יצירת חשבון אופציונלית |
| SCIM | `/admin/scim` (`scim.manage`) | מושך משתמשים/קבוצות; התנגשויות מדולגות ואינן נלקחות; משתמשים שהוסרו מושבתים |

**כלל הקישור (social ו-SAML):** זהות חיצונית לעולם אינה מצורפת לחשבון מקומי קיים לפי שם או מייל. משתמשים מקשרים במפורש מתוך *אבטחת חשבון*;
חשבון שנוצר על ידי ספק אינו כולל סיסמה ואינו יכול לנתק את הספק היחיד שלו.

## 5. הגנה על אפליקציות ללא SSO — outpost‏ (`/admin/proxy`, `proxy.manage`)
רושמים אפליקציה (כתובת חיצונית, מצב, קבוצה נדרשת אופציונלית, אורך סשן).
מצב *Forward*: ה-reverse proxy שלכם קורא ל-`/outpost.nativesso/auth` (או `/auth/nginx`).
מצב *Proxy*: NativeSSO מעבירה אל ה-upstream. יש לנתב את `/outpost.nativesso/` של מארח האפליקציה אל NativeSSO.
חברות בקבוצה נבדקת מחדש בכל בקשה. כותרות זהות: `X-NativeSSO-User/Email/Name/Uid/Groups` ו-`Remote-*`.
הגדרות מאומתות ל-nginx, ‏Traefik, ‏Caddy, ‏Apache ו-Envoy (והערות ל-ingress-nginx ול-HAProxy) נמצאות ב-[reverse-proxy.md](reverse-proxy.md).

## 6. אוטומציה והודעות

* **מייל** (`NATIVESSO_SMTP_*`): תור עמיד הנשלח על ידי ה-worker עם ניסיונות חוזרים.
* **משימות מתוזמנות** (`/admin/tasks`, `tasks.manage`): `cleanup`, ‏`audit-retention` (כבויה), ‏`scim-sync`, ‏`key-rotation` (כבויה), ‏`pki-expiry`.
  הפעלה/כיבוי, מרווח/שמירה, *הרץ עכשיו*.
* **התראות** (`/admin/notifications`, `notifications.manage`): כללים התואמים אירועי ביקורת (`auth.*`, `pki.certificate_expiring`, `*`)
  לכתובת מייל או ל-webhook חתום (`X-NativeSSO-Signature: sha256=HMAC`).
* **Blueprints** (`nativesso blueprint apply file.yaml`): קבוצות, תפקידים, אפליקציות, ספקי SAML, אפליקציות proxy וכללי התראה כקוד; אידמפוטנטי ותוסף בלבד.

## 7. מיתוג (`/admin/branding`, `branding.manage`)
שם מוצר, צבע הדגשה, שורת פתיחה וכותרת תחתונה לכל דומיין מותאם (host) או כברירת מחדל. מראה בלבד: כל הדומיינים חולקים issuer וספרייה אחד. אין לוגואים.

## 8. PKI פרטי (`/admin/pki`)
ארבע הרשאות מפרידות תפקידים: `pki.admin` (רשויות, פרופילים, OIDs, הוצאה משימוש, ביטול), `pki.request`, `pki.approve` (לעולם לא הבקשה שלכם), `pki.read`.

1. **רשויות** — יוצרים root בחתימה עצמית ואז CA כפופות (path length, תוקף שלעולם אינו חורג מההורה). אחסון מפתח: *software* (מוצפן, דורש `NATIVESSO_ENCRYPTION_KEY`),
   *file* (קובץ 0600, למשל root לא מקוון) או שירות חתימה *חיצוני* (המפתח לעולם אינו עוזב אותו).
2. **רישום OID** — נותנים שמות ל-OIDs בענף הפרטי שלכם עם סוג ערך וברירת מחדל; אפשר לסמן critical.
3. **פרופילים** — key usage, ‏extended key usage, מגבלות תוקף, סוגי SAN, אלגוריתמי מפתח, גודל RSA מינימלי, הרחבות מותאמות.
4. **בקשות** (`/admin/pki/requests`) — המבקש מדביק CSR; מאשר מאשר (מנפיק) או דוחה. האילוצים נבדקים בהגשה ושוב באישור.
5. **תעודות** (`/admin/pki/certificates`) — הורדה עם שרשרת; `pki.admin` מבטל עם סיבה.
6. **ביטול ואמון** — `/pki/crl/<id>.crl`, ‏`/pki/ocsp/<id>`, ‏`/pki/ca/<id>.crt`, ‏`/pki/chain/<id>.pem`, ‏`/pki/bundle.pem`; כולם משובצים בתעודות שהונפקו.
7. **בדיקה** (`/admin/pki/inspect`) — מדביקים שרשרת; רואים פרטים והאם היא מגיעה לחבילת האמון שלכם.
