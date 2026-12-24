# מדריך תפעול

## מעבר לסכמה 54

הגרסה מיועדת לבדיקות בלבד. אין לשלב גרסאות ישנות וחדשות. עצרו את כל התפקידים, שמרו גיבוי ואמתו אותו. שמרו את מפתח ההצפנה המקורי בנפרד. הפעילו את הקובץ החדש עם המפתח המקורי והריצו `nativesso admin protect-secrets` פעם אחת לפני הפעלת התפקידים. אם לא הוגדר בעבר מפתח ולא היו סודות מוצפנים, צרו מפתח אקראי של 32 בתים. במקרה של שגיאה עצרו ובדקו את המפתח ואת הגיבוי. שחזור PostgreSQL דורש מסד חדש וריק. ב־SQLite שמרו את העותק `.before-restore`. לפני החלפת מפתח עצרו שוב את כל התפקידים.

במערכת חדשה יוצרים מנהל בשורת הפקודה ונרשמים לאימות נוסף בדף `/account/security`. יישומים חדשים דורשים שיוך מפורש. אסימוני שירות תקפים ל־90 יום, כולל תקופת מעבר של 90 יום לאסימונים קיימים. ברירת המחדל החדשה לניתוק מחוסר פעילות היא 30 דקות. שרת RADIUS דורש Message-Authenticator בבקשות ובתשובות גישה. לפרטים ראו [מדריך התפעול](../HARDENING.md).


## 1. תפקידים ושירותים

קובץ אחד, כמה פקודות (ראו `deploy/*.service` ליחידות systemd מוקשחות):

| פקודה | מטרה |
| --- | --- |
| `nativesso server` | ממשק ווב, נקודות קצה של OIDC/SAML/SCIM/PKI, ה-outpost. בפרודקשן מאחורי TLS |
| `nativesso worker` | שולח מייל ו-webhooks, מריץ משימות מתוזמנות וסנכרוני ספריות |
| `nativesso ldap` | מאזין LDAP/LDAPS |
| `nativesso radius` | מאזין RADIUS ב-UDP |
| `nativesso setup` | דף התקנה מודרכת על loopback מוגן בטוקן |

מריצים לפחות `server` ו-`worker`. `ldap` ו-`radius` אופציונליים.

## 2. התקנה
1. מורידים את קובץ ההרצה לארכיטקטורה שלכם ומאמתים אותו (סעיף 8).
2. מריצים `nativesso setup` בשרת; הוא מאתחל את מסד הנתונים, מייצר סודות וקובץ סביבה, מתקין את הקובץ וכותב יחידות systemd מוקשחות.
   פותחים את כתובת ה-loopback שהודפסה, מחילים, ואז מריצים בשרת `nativesso admin create --username admin` עם קובץ הסביבה של השירות.
3. עבור PostgreSQL יוצרים קודם את ה-role ואת מסד הנתונים; ל-SQLite אין צורך בכלום.
4. מציבים reverse proxy שמסיים TLS לפני `server` (או משתמשים בתעודות שלכם). יש לשמור על כותרת `Host` המקורית ולא לאפשר ל-proxy לשכתב הפניות (ב-nginx ‏`proxy_redirect off`, ב-Apache בלי `ProxyPassReverse`); ראו [reverse-proxy.md](reverse-proxy.md) סעיף 6.

## 3. הגדרות (משתני סביבה)

| משתנה | משמעות | ברירת מחדל |
| --- | --- | --- |
| `NATIVESSO_LISTEN` | כתובת האזנה של השרת | `127.0.0.1:8080` |
| `NATIVESSO_ISSUER` | הכתובת הציבורית (חייבת HTTPS מלבד loopback) | `http://127.0.0.1:8080` |
| `NATIVESSO_DATABASE_DRIVER` | `postgres` או `sqlite` | `postgres` |
| `NATIVESSO_DATABASE_URL` | מחרוזת חיבור | חובה (`file:nativesso.db` ל-SQLite) |
| `NATIVESSO_ENCRYPTION_KEY` | מפתח base64 של 32 בתים: סודות MFA, מפתחות CA תוכנתיים, טוקנים של שירות חתימה. **זהה בכל הצמתים, מגובה בנפרד** | לא מוגדר |
| `NATIVESSO_OIDC_ENABLED` | הפעלת ספק OIDC (ניסיוני) | `false` |
| `NATIVESSO_SAML_ENABLED` | הפעלת SAML IdP ומקורות | `false` |
| `NATIVESSO_SCIM_ENABLED` | הפעלת ספק SCIM | `false` |
| `NATIVESSO_ALLOW_PRIVATE_EGRESS` | מתיר ל-webhooks, ספקי זהות, מקורות SCIM ושירותי חתימה לגשת ל-loopback ולרשתות פרטיות (link-local/metadata נשארים חסומים) | `false` |
| `NATIVESSO_HTTP_EGRESS_CIDRS` | רשימת קידומות מופרדת בפסיקים: קריאות יוצאות וחיבורי LDAP/RADIUS/SMTP יוכלו להגיע רק אליהן | לא מוגדר |
| `NATIVESSO_PKI_KEY_DIR` | תיקייה שבה מותר ליצור מפתחות CA חדשים בקובץ; כשלא מוגדר, גיבוי הקבצים אינו זמין ל-CA חדשים | לא מוגדר |
| `NATIVESSO_DATABASE_ALLOW_INSECURE` | מקבל חיבור PostgreSQL לא מוצפן למארח אחר (אחרת `sslmode` חייב להיות `require`, ‏`verify-ca` או `verify-full`) | `false` |
| `NATIVESSO_TIMING_FLOOR_MS` | הזמן המינימלי (0 עד 5000 מ"ש) שבדיקת סיסמה ובקשת איפוס סיסמה אורכות, כך שהזמן אינו מגלה אם חשבון קיים או מגובה בספרייה. ספרייה שעונה לאט יותר מכך עדיין ניכרת. ‏0 מכבה. | `500` |
| `NATIVESSO_LDAP_ENABLED` | מאפשר ל-`nativesso ldap` (שרת ה-LDAP המובנה) לעלות; כש-`false` הוא רושם הודעה ויוצא בקוד 0 | `false` |
| `NATIVESSO_RADIUS_ENABLED` | מאפשר ל-`nativesso radius` (שרת ה-RADIUS המובנה) לעלות; אותה התנהגות | `false` |
| `NATIVESSO_SMTP_HOST/PORT/TLS/USERNAME/PASSWORD/FROM` | דואר יוצא (`TLS`: ‏`starttls`, ‏`tls`, ‏`none`=רק loopback) | כבוי |
| `NATIVESSO_LDAP_LISTEN/BASE_DN/ALLOW_ANONYMOUS/SEARCH_LIMIT/TLS_MODE/TLS_CERT/TLS_KEY` | ברירות מחדל ל-LDAP (הגדרות מסד הנתונים גוברות) | loopback, ללא הצפנה |
| `NATIVESSO_RADIUS_LISTEN/ALLOWED_NETWORK/SECRET` | ברירות מחדל ל-RADIUS (לקוחות בממשק גוברים) | loopback |

מפתח מייצרים עם `openssl rand -base64 32`. יש להתייחס לקובץ הסביבה כאל סוד.

**הרצת פקודות מהמעטפת.** יחידות ה-systemd טוענות את `/etc/nativesso/nativesso.env` בעצמן, אך פקודה שמוקלדת במעטפת (`admin`, ‏`backup`, ‏`blueprint`, …) רואה רק את הסביבה של המעטפת. לכן NativeSSO קוראת אוטומטית את `/etc/nativesso/nativesso.env` כשמסד הנתונים אינו מוגדר; משתנים שייצאתם תמיד גוברים. אפשר להשתמש ב-`nativesso --env-file PATH <command>` (או `NATIVESSO_ENV_FILE=PATH`) לקובץ אחר. הקובץ בדרך כלל קריא רק למשתמש השירות, לכן מריצים למשל `sudo -u nativesso nativesso admin ...`; אם הקובץ קיים אך לא קריא, השגיאה אומרת זאת.

## 4. מדריך שורת פקודה

```
nativesso admin create --username U [--email E] [--display-name N]   (סיסמה מ-NATIVESSO_ADMIN_PASSWORD או מ-stdin)
nativesso admin reset-password|enable|disable --username U
nativesso admin test-email --to ADDRESS
nativesso admin rotate-signing-key
nativesso admin rotate-encryption-key          (דורש NATIVESSO_ENCRYPTION_KEY ו-NATIVESSO_NEW_ENCRYPTION_KEY)
nativesso backup --to FILE | backup-verify FILE | restore --from FILE [--force]
nativesso blueprint validate|apply [--dry-run] FILE
nativesso update keygen|sign|verify|apply|rollback ...
nativesso version
```

## 5. גיבוי ושחזור
* `nativesso backup --to /var/backups/x.db` פועל בזמן שהשרת רץ (גיבוי מקוון של SQLite; ב-PostgreSQL משתמשים ב-`pg_dump` שחייב להיות מותקן).
  הקבצים נוצרים בהרשאות `0600`, אינם נדרסים ומאומתים.
* `nativesso backup-verify FILE` בודק שלמות וגרסת סכמה.
* שחזור: עוצרים את כל התפקידים, מריצים `nativesso restore --from FILE --force`, מפעילים מחדש. הקובץ הישן נשמר כ-`<db>.before-restore`.
  גיבוי מסכמה חדשה יותר נדחה.
* **גיבוי מכיל סודות** (מפתחות חתימה, פרטי גישה של מחברים, נתוני MFA מוצפנים). יש להגן עליו כמו על מסד הנתונים ולשמור את
  `NATIVESSO_ENCRYPTION_KEY` במקום *אחר*. **יש לבדוק שחזור באופן קבוע.**

## 6. החלפת מפתחות
* מפתח חתימה של OIDC: `admin rotate-signing-key`, או הפעלת המשימה `key-rotation`. מפתחות ישנים נשארים ב-JWKS למשך 24 שעות.
* מפתח הצפנה: מגדירים `NATIVESSO_NEW_ENCRYPTION_KEY`, מריצים `admin rotate-encryption-key`, ואז מחליפים את `NATIVESSO_ENCRYPTION_KEY` בכל צומת ומפעילים מחדש.
  מפתח נוכחי שגוי אינו משנה דבר.
* תעודת חתימה של SAML: הכנה (stage) ← ייבוא מחדש של metadata אצל הספקים ← הפעלה (בממשק הניהול).
* מפתחות CA, סודות מחברים וסודות משותפים מוחלפים על ידי יצירה מחדש/עריכה בדפים שלהם.

## 7. זמינות גבוהה
ראו `docs/HA.md`. בקצרה: PostgreSQL, לפחות 2 `server` ו-2 `worker`, מאזן עומסים על `/health/ready`, מפתח הצפנה ו-issuer זהים בכל מקום.
NativeSSO אינה מספקת failover למסד הנתונים. מטמוני תצורה (hosts, מיתוג) מתרעננים תוך כ-5 שניות. לשדרוג זה יש לעצור את כל התפקידים.

## 8. מהדורות, עדכונים, חזרה לאחור
* מאמתים קבצי הרצה שהורדו מול סכומי הביקורת של המהדורה.
* אתרים ללא רשת: `nativesso update sign|verify|apply` עם מפתח Ed25519; `apply` שומר את הקובץ הקודם כ-`<target>.previous`, מסרב להוריד גרסה ללא
  `--allow-downgrade`, ואינו מפעיל מחדש שירותים (מפעילים אותם בעצמכם). `update rollback --pubkey release.pub` דורש את המניפסט החתום המקורי של הגרסה הקודמת ואת החתימה.
* בחזרה לגרסה הקודמת משחזרים יחד מסד נתונים, מפתח וקובץ הרצה תואמים.

## 9. ניטור ולוגים
* `GET /health/live` (התהליך חי), ‏`GET /health/ready` (מסד הנתונים נגיש ← 200, אחרת 503).
* הלוגים הולכים ל-journal (מובנים). אירועי אבטחה נמצאים ביומן הביקורת (`/admin/audit`): ‏`auth.login_blocked`, ‏`auth.new_location`,
  ‏`ldap.bind_denied_by_policy`, ‏`pki.certificate_expiring`, ‏`*.created/deleted`, …
* משתמשים בכללי התראה כדי לקבל במייל או ב-webhook אירועים שחשובים לכם.
* תורי המייל וה-webhook מנסים שוב עם backoff (דקה, מוכפל עד 6 שעות, 8 ניסיונות).

## 10. פתרון תקלות

| סימפטום | מה לבדוק |
| --- | --- |
| משתמשים לא מצליחים להפעיל MFA / יצירת CA נכשלת | `NATIVESSO_ENCRYPTION_KEY` חסר או שאינו 32 בתים |
| אין מיילים | דף *Email* (`/admin/email`: ההגדרות בשימוש, *שליחת הודעת בדיקה*) או ‏`NATIVESSO_SMTP_*`, ה-worker רץ, ‏`nativesso admin test-email`, שגיאות outbox בלוגים |
| נתיבי SCIM/SAML/OIDC מחזירים 404 | המשתנה `NATIVESSO_*_ENABLED=true` המתאים אינו מוגדר בצומת זה |
| ה-outpost נכנס ללולאת התחברות | `/outpost.nativesso/` אינו מנותב ל-NativeSSO במארח האפליקציה; עוגיות חסומות; הפרש שעונים |
| מקור SAML "social_failed" | בדקו בלוגים את הסיבה המדויקת (חתימה, audience, זמן); שעונים בטווח דקה |
| bind ב-LDAP נכשל למשתמש תקין | מדיניות קבוצת bind; מצב TLS (נדרש StartTLS לפני bind) |
| התקן RADIUS לא מצליח להתחבר עם MFA | ההתקן אינו תומך ב-Access-Challenge; השתמשו בשיטה אחרת |
| כולם נחסמו אחרי מתקפה | חלונות ההאטה הם 15 דקות; מאחורי proxy כל המשתמשים חולקים את כתובתו |
| שחזור נדחה | סכמת הגיבוי חדשה מקובץ ההרצה: השתמשו במהדורה חדשה יותר |

## 11. רשימת הקשחה לפרודקשן (קצרה)
issuer ב-HTTPS; מפתח הצפנה מוגדר ומגובה בנפרד; גיבויים מתוזמנים עם שחזור נבדק; שני צמתים או יותר על PostgreSQL; SMTP מוגדר; לחשבונות המנהל יש MFA;
פרוטוקולים שאינם בשימוש נשארים כבויים; טוקנים של חשבונות שירות נשמרים במנהל סודות; סוקרים אירועי ביקורת וכללי התראה.


**שדרוג.** גרסה חדשה עשויה לדרוש הגדרות שאינן בקובץ הסביבה הישן. `nativesso migrate-env [--env-file PATH]` מוסיף את החסרות, בערכים ששומרים על ההתקנה כפי שהייתה, ואינו משנה משתנה שכבר מוגדר בקובץ. הוא רץ אוטומטית לפני הפעלת כל שירות (`ExecStartPre=-+`, כ-root) ואחרי `nativesso update apply`. מה נוסף: ‏`NATIVESSO_LDAP_ENABLED` / `NATIVESSO_RADIUS_ENABLED` (‏`true` אם יחידת ה-systemd של התפקיד מותקנת, אחרת `false`), ‏`NATIVESSO_ALLOW_PRIVATE_EGRESS=false`, ו-`NATIVESSO_DATABASE_ALLOW_INSECURE=true` רק אם כתובת PostgreSQL למארח אחר ללא TLS (תקנו את הכתובת והחזירו ל-`false`). כל תוספת מסומנת בהערה בקובץ. יחידות שהותקנו לפני הגרסה זו צריכות את שורת ה-`ExecStartPre` (העתיקו מ-`deploy/`), או להריץ את הפקודה ידנית.
