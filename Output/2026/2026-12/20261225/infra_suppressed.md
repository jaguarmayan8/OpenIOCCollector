# Shared-infrastructure domains suppressed from the CDB list

213527 URL(s) across 194 host(s) - 96.6% of 220999 rows with a host.

These are platform domains, not payload domains. Blocking them would
match the platform instead of the malware. The full URLs are preserved
in the day's release asset (`iocs-<date>`).

| Host | URLs | Matched rule | Sample URL |
| --- | --- | --- | --- |
| `raw.githubusercontent.com` | 208820 | `platform:githubusercontent.com` | https://raw.githubusercontent.com/DianaGakuya/phase-1-arrow-functions/refs/heads/master/test/public/fonts/fa-solid-700.ttf |
| `github.com` | 4100 | `platform:github.com` | https://github.com/ggg30585-source/uno-arena-releases/releases/download/V1/Uno-Arena-Client.zip |
| `gitlab.com` | 135 | `platform:gitlab.com` | https://gitlab.com/api/v4/projects/54314161/packages/generic/xmrig-aarch64-static/2026-07-23/xmrig-aarch64-static |
| `www.dropbox.com` | 121 | `platform:dropbox.com` | https://www.dropbox.com/scl/fi/909osx1le8lb39x40uxqq/PlayUno-Setup.exe?rlkey=3gexbtrpjtb6o8hu48iprf57l&st=gvtz4rz8&dl=1 |
| `release-assets.githubusercontent.com` | 81 | `platform:githubusercontent.com` | https://release-assets.githubusercontent.com/github-production-release-asset/1504321584/e7ab13df-9846-4401-b7c2-5a78422064bb?sp=r&sv=2018-11-09&sr=b&spr=https&se=2026-12-25T10%3A39%3A00Z&rscd=attachment%3B+filename%3DUno-Arena-Client.zip&rsct=application%2Foctet-stream&skoid=96c2d410-5711-43a1-aedd-ab1947aa7ab0&sktid=398a6654-997b-47e9-b12b-9515b896b4de&skt=2026-12-25T09%3A38%3A54Z&ske=2026-12-25T10%3A39%3A00Z&sks=b&skv=2018-11-09&sig=NM8nR9H5PPT10BzFAfFrBpU7mvBdhSNjoEyKybWm0VU%3D&jwt=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJnaXRodWIuY29tIiwiYXVkIjoicmVsZWFzZS1hc3NldHMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwia2V5Ijoia2V5MSIsImV4cCI6MTc5ODE5NTU5MCwibmJmIjoxNzk4MTkxOTkwLCJwYXRoIjoicmVsZWFzZWFzc2V0cHJvZHVjdGlvbi5ibG9iLmNvcmUud2luZG93cy5uZXQifQ.YhhzXoLKmdYzYXPpfFVRufcdDK-DT3-WmCQ64DA86Ps&response-content-disposition=attachment%3B%20filename%3DUno-Arena-Client.zip&response-content-type=application%2Foctet-stream |
| `cdn.discordapp.com` | 30 | `platform:discordapp.com` | https://cdn.discordapp.com/attachments/1567274897288335430/1584667858410147961/Uno-Arena-Client.zip?ex=6b2adc73&is=6b298af3&hm=6af0594d55493d9ac5f79435647768e0701f73f08cc4853d7e8ba0061e9fc063& |
| `drive.google.com` | 22 | `platform:drive.google.com` | https://drive.google.com/uc?export=download&id=1JUTpPB3o1OST-7GsWYnW9WrZf5LN1FBz |
| `files.catbox.moe` | 9 | `platform:catbox.moe` | https://files.catbox.moe/vtinsw.bin |
| `www.mediafire.com` | 6 | `platform:mediafire.com` | https://www.mediafire.com/file_premium/kgx0b84tm3wfjxj/CrimsonMods.zip/file |
| `pins-talks-towns-yes.trycloudflare.com` | 5 | `platform:trycloudflare.com` | https://pins-talks-towns-yes.trycloudflare.com/README_BECAUSE_FLAMINGO_IS_MY_FAVORITE_YOUTUBE.txt |
| `alphaprod.s3.amazonaws.com` | 4 | `platform:amazonaws.com` | https://alphaprod.s3.amazonaws.com/AWS/100__destined_for_your_love_936022961/node-kit-selfbuild.tar.gz |
| `sip-exciting-maximum-assurance.trycloudflare.com` | 4 | `platform:trycloudflare.com` | https://sip-exciting-maximum-assurance.trycloudflare.com/boot.sh?l=diag |
| `dpaste.com` | 3 | `platform:dpaste.com` | https://dpaste.com/4J5YXJ5XN.txt |
| `finances-horizon-distance-architects.trycloudflare.com` | 3 | `platform:trycloudflare.com` | https://finances-horizon-distance-architects.trycloudflare.com/dl/robrun-spoofer/RobRunSpoofer-v1.5.9-x64.zip |
| `pixeldrain.com` | 3 | `platform:pixeldrain.com` | https://pixeldrain.com/api/file/3aq3Qfd6?download |
| `min-responsibilities-characterization-grateful.trycloudflare.com` | 2 | `platform:trycloudflare.com` | https://min-responsibilities-characterization-grateful.trycloudflare.com/get/alore |
| `storage.googleapis.com` | 2 | `platform:storage.googleapis.com` | https://storage.googleapis.com/gts-files-2026/3fea1f0b-c532-4ccf-82f0-3f6b8c625b75/Mirwell_Express_Load314752.html |
| `blah-restrictions-nicholas-totally.trycloudflare.com` | 1 | `platform:trycloudflare.com` | https://blah-restrictions-nicholas-totally.trycloudflare.com/d/769a589d7dccd96d/xmrig-x64 |
| `workik-widget-assets.s3.amazonaws.com` | 1 | `platform:amazonaws.com` | https://workik-widget-assets.s3.amazonaws.com/banner_avp_800x800.jpg |
| `ev6bpo4ntaqhxtwt.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://ev6bpo4ntaqhxtwt.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `h4jfqeuvx9i3vez.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://h4jfqeuvx9i3vez.s3.ap-south-1.amazonaws.com/eChallan.apk |
| `vkli3f4adgblfx.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://vkli3f4adgblfx.s3.ap-south-1.amazonaws.com/eChallan.apk |
| `vmm1y4ffr3pp8.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://vmm1y4ffr3pp8.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `27ypa6k7ddg0.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://27ypa6k7ddg0.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `g4s5784ghn7m.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://g4s5784ghn7m.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `olyqhjdlxx9ia9iq.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://olyqhjdlxx9ia9iq.s3.ap-south-1.amazonaws.com/eChallan.apk |
| `95g36sh60e57.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://95g36sh60e57.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `h2sceic15gmb5y64.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://h2sceic15gmb5y64.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `nh2mqgz59mvuqhi.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://nh2mqgz59mvuqhi.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `w2s0ltjzgmlz.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://w2s0ltjzgmlz.s3.ap-northeast-1.amazonaws.com/kenpo.apk |
| `4fkkzbs40g3v32z.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://4fkkzbs40g3v32z.s3.ap-south-1.amazonaws.com/eChallan.apk |
| `1gjihyi48s3g8.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://1gjihyi48s3g8.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `on8okjjom56cgjzj.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://on8okjjom56cgjzj.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `xdd3colr3edt46ul.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://xdd3colr3edt46ul.s3.ap-northeast-1.amazonaws.com/kenpo.apk |
| `lah37iglmp09sovg.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://lah37iglmp09sovg.s3.ap-south-1.amazonaws.com/eChallan.apk |
| `4nt68vnmdk5zszn5.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://4nt68vnmdk5zszn5.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `htdebps3mj75li59.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://htdebps3mj75li59.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `k0b3mnpm7lpls4m8.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://k0b3mnpm7lpls4m8.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `4ib99n6fastdxa.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://4ib99n6fastdxa.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `5yjt8ldnmno1cqpm.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://5yjt8ldnmno1cqpm.s3.ap-northeast-1.amazonaws.com/kenpo.apk |
| `3tmi0o3zg9bq.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://3tmi0o3zg9bq.s3.ap-northeast-1.amazonaws.com/kenpo.apk |
| `b5dnj34ghj4q.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://b5dnj34ghj4q.s3.ap-south-1.amazonaws.com/eChallan.apk |
| `xbxfbmb7i9r9n.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://xbxfbmb7i9r9n.s3.ap-northeast-1.amazonaws.com/kenpo.apk |
| `i5myblot9fro6kg.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://i5myblot9fro6kg.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `mtebjyeqy6ukv.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://mtebjyeqy6ukv.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `zjjtrnam22spaw.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://zjjtrnam22spaw.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `99ugnt5p8btj.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://99ugnt5p8btj.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `y7brhr9s8y1p3jvz.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://y7brhr9s8y1p3jvz.s3.ap-south-1.amazonaws.com/eChallan.apk |
| `jssh7esg6f1y.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://jssh7esg6f1y.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `hdtu1invik7lu.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://hdtu1invik7lu.s3.ap-northeast-1.amazonaws.com/kenpo.apk |

_...and 144 more hosts._
