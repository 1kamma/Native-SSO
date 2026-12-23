# תיעוד NativeSSO (עברית)

**לפני שדרוג יש לקרוא את [הוראות המעבר](operations.md). אין אישור לשימוש בייצור.**

NativeSSO היא פלטפורמת זהויות והתחברות יחידה (SSO) לאירוח עצמי, המסופקת כ**קובץ הרצה סטטי אחד** ב-Go
(AMD64 או ARM64) ורצה תחת systemd עם PostgreSQL או SQLite. אין צורך בקונטיינרים, ב-Python או בסביבת ריצה מחולצת.

English: [../en/README.md](../en/README.md)

## סדר קריאה מומלץ

| מסמך | קהל יעד | תוכן |
| --- | --- | --- |
| [README.md](README.md) (קובץ זה) | כולם | מה המוצר עושה, ארכיטקטורה, התחלה מהירה, בגרות |
| [administration.md](administration.md) | מנהלי מערכת | כל יכולת, איפה למצוא אותה ואיך להשתמש בה |
| [reverse-proxy.md](reverse-proxy.md) | מנהלי מערכת, מהנדסי רשת | הגנה על אפליקציות באמצעות ה-outpost; הגדרות מאומתות ל-nginx, ‏Traefik, ‏Caddy, ‏Apache, ‏Envoy, והערות ל-ingress-nginx ול-HAProxy; פתרון תקלות |
| [operations.md](operations.md) | אחראי תפעול / SRE | התקנה, הגדרות, שורת פקודה, גיבוי, החלפת מפתחות, עדכונים, זמינות גבוהה, פתרון תקלות |
| [security-and-limits.md](security-and-limits.md) | בוחני אבטחה ומקבלי החלטות | מודל האבטחה, מה ממומש ומה לא, מגבלות ידועות |
| [REVIEW-CHECKLIST.md](REVIEW-CHECKLIST.md) | בוחנים אנושיים | בדיקות שלב-אחר-שלב ודף הערכה לפני אימוץ המערכת |

הערות הנדסיות ישנות יותר נמצאות ב-`docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, `docs/TASKS.md`, `docs/HA.md` ו-`docs/CONFORMANCE.md`.

## מה המערכת עושה

| תחום | יכולות |
| --- | --- |
| זהות | משתמשים, קבוצות מקוננות, חשבונות שירות, RBAC (גלובלי ומוגבל לאפליקציה/קבוצה בודדת), יומן ביקורת |
| אימות | סיסמאות (Argon2id), TOTP עם קודי שחזור, מפתחות גישה (WebAuthn), מדיניות אימות מוגבר, שחזור סיסמה במייל, האטת ניסיונות התחברות, התראה על מיקום חדש |
| פרוטוקולים (ספק) | OpenID Connect (זרימת קוד + PKCE, רוטציית refresh, ביטול), SAML 2.0 IdP (SSO, התנתקות יחידה, טענות חתומות), ספק SCIM 2.0, שרת LDAP/LDAPS, שרת RADIUS (PAP, אתגר MFA) |
| פדרציה (צרכן) | מקורות Social/OIDC, מקורות SAML, מקור SCIM, מקור LDAP (סנכרון + bind), מקור RADIUS (כולל Access-Challenge) |
| הגנה על אפליקציות | Outpost של forward-auth ו-reverse-proxy לאפליקציות ללא SSO |
| אוטומציה | משימות מתוזמנות, התראות במייל וב-webhook, Blueprints (תצורה כקוד) |
| תפעול | גיבוי/שחזור, החלפת מפתחות, עדכונים חתומים ללא רשת, מיתוג לפי דומיין, בדיקת מוכנות |
| PKI | היררכיית CA פרטית, פרופילים, רישום OID, תהליך אישור, CRL, OCSP, חבילת אמון, חותם חיצוני |

## הארכיטקטורה בתמונה

```
 דפדפנים, אפליקציות, התקני רשת
            |
   +--------+---------+---------------+--------------+
   |  תפקיד server    |  תפקיד ldap   | תפקיד radius |   קובץ אחד, פקודות שונות
   |  ממשק ווב + API  |  LDAP/LDAPS   |  RADIUS/UDP  |
   +--------+---------+-------+-------+------+-------+
            |                 |              |
            +------------- מסד נתונים --------+      PostgreSQL (מספר צמתים) או SQLite (צומת יחיד)
                              |
                       תפקיד worker  (מייל, webhooks, משימות מתוזמנות, סנכרון ספריות)
```

כל המצב נשמר במסד הנתונים. אפשר להריץ כמה תהליכי `server` ו-`worker` מעל אותו PostgreSQL; עבודה נתפסת באמצעות lease.

## התחלה מהירה (פיתוח)

```bash
go test ./...
export NATIVESSO_DATABASE_DRIVER=sqlite
export NATIVESSO_DATABASE_URL=file:nativesso.db
# מסד חדש בלבד. שמרו את המפתח במקום מאובטח לפני ההפעלה.
export NATIVESSO_ENCRYPTION_KEY="$(openssl rand -base64 32)"
go run ./cmd/nativesso admin create --username admin
go run ./cmd/nativesso server
```

בשרת אמיתי משתמשים בדף ההתקנה המודרכת (`nativesso setup`), המתואר ב-[operations.md](operations.md).

## בגרות וכנות

* חבילת הבדיקות (יחידה + קצה-לקצה) עוברת על SQLite ועל PostgreSQL 16.
* חבילת הבדיקות של OpenID Foundation **לא** הורצה; OIDC כבוי אלא אם `NATIVESSO_OIDC_ENABLED=true`, ויש להתייחס אליו כבלתי מוכח מול לקוחות צד שלישי.
* יכולות רבות נבדקו רק מול NativeSSO עצמה ולא מול מוצרים של ספקים (Azure AD/Okta עבור SCIM, ספקי שירות אמיתיים עבור SAML, nginx/Traefik/Caddy אמיתיים עבור ה-outpost, התקני רשת אמיתיים עבור RADIUS). [רשימת הבדיקה](REVIEW-CHECKLIST.md) מציינת היכן על בוחן אנושי לאמת זאת בסביבה שלו.
* רשימה מלאה של פערים: [security-and-limits.md](security-and-limits.md).
