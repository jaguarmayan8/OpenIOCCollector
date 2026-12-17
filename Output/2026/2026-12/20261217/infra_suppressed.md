# Shared-infrastructure domains suppressed from the CDB list

125417 URL(s) across 92 host(s) - 97.5% of 128634 rows with a host.

These are platform domains, not payload domains. Blocking them would
match the platform instead of the malware. The full URLs are preserved
in the day's release asset (`iocs-<date>`).

| Host | URLs | Matched rule | Sample URL |
| --- | --- | --- | --- |
| `raw.githubusercontent.com` | 120005 | `platform:githubusercontent.com` | https://raw.githubusercontent.com/azeem-io/TicTacToe-Multiplayer/refs/heads/main/server/init |
| `github.com` | 4774 | `platform:github.com` | https://github.com/hcigejomitic/Quest-Alias-Freeze-Fix---SKSE/releases/download/v1.2/Quest.Alias.Freeze.Fix.-.SKSE.zip |
| `www.dropbox.com` | 121 | `platform:dropbox.com` | https://www.dropbox.com/scl/fi/fonzsph5ck6wpzsl6knfb/build1.exe?rlkey=vz44mda2ee5onemfxfqrrtnri&st=4b7mrb5q&dl=1 |
| `gitlab.com` | 117 | `platform:gitlab.com` | https://gitlab.com/api/v4/projects/xxxx-group2544351%2Fxxx/packages/generic/Pdf-wan/latest/PDF-READER.apk |
| `drive.google.com` | 96 | `platform:drive.google.com` | https://drive.google.com/uc?export=download&id=1Q3TGAz3pg7DNQ_5hjAD2mlhUQd7zkIDn |
| `cdn.discordapp.com` | 90 | `platform:discordapp.com` | https://cdn.discordapp.com/attachments/1576038460299550770/1582569658232610836/Latest_New_Version.zip |
| `release-assets.githubusercontent.com` | 81 | `platform:githubusercontent.com` | https://release-assets.githubusercontent.com/github-production-release-asset/1487150286/70745acb-3875-4d0a-9524-a40f204287ae?sp=r&sv=2018-11-09&sr=b&spr=https&se=2026-12-07T15%3A29%3A57Z&rscd=attachment%3B+filename%3DInstaller-x64-v1.3.7.zip&rsct=application%2Foctet-stream&skoid=96c2d410-5711-43a1-aedd-ab1947aa7ab0&sktid=398a6654-997b-47e9-b12b-9515b896b4de&skt=2026-12-07T14%3A29%3A41Z&ske=2026-12-07T15%3A29%3A57Z&sks=b&skv=2018-11-09&sig=4jIHdjYE%2FbodUpeIdh5HOuhir%2FKi8JZk2KgvElZdxzI%3D&jwt=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJnaXRodWIuY29tIiwiYXVkIjoicmVsZWFzZS1hc3NldHMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwia2V5Ijoia2V5MSIsImV4cCI6MTc5NjY1NTkyMiwibmJmIjoxNzk2NjU0MTIyLCJwYXRoIjoicmVsZWFzZWFzc2V0cHJvZHVjdGlvbi5ibG9iLmNvcmUud2luZG93cy5uZXQifQ.kCAob_LYsCpBPI2qNIUtBORUi6HC17BEMDRPtRoqGh8&response-content-disposition=attachment%3B%20filename%3DInstaller-x64-v1.3.7.zip&response-content-type=application%2Foctet-stream |
| `files.catbox.moe` | 15 | `platform:catbox.moe` | https://files.catbox.moe/lboj08 |
| `circuits-partners-resolved-peas.trycloudflare.com` | 8 | `platform:trycloudflare.com` | https://circuits-partners-resolved-peas.trycloudflare.com/sh?t=171k1 |
| `www.mediafire.com` | 6 | `platform:mediafire.com` | https://www.mediafire.com/file/s8rfhnrc8z47ln5/valorant_v1.0 |
| `pins-talks-towns-yes.trycloudflare.com` | 5 | `platform:trycloudflare.com` | https://pins-talks-towns-yes.trycloudflare.com/README_BECAUSE_FLAMINGO_IS_MY_FAVORITE_YOUTUBE.txt |
| `alphaprod.s3.amazonaws.com` | 4 | `platform:amazonaws.com` | https://alphaprod.s3.amazonaws.com/AWS/100__destined_for_your_love_936022961/node-kit-selfbuild.tar.gz |
| `pixeldrain.com` | 4 | `platform:pixeldrain.com` | https://pixeldrain.com/api/file/3aq3Qfd6?download |
| `sip-exciting-maximum-assurance.trycloudflare.com` | 4 | `platform:trycloudflare.com` | https://sip-exciting-maximum-assurance.trycloudflare.com/boot.sh?l=diag |
| `dpaste.com` | 3 | `platform:dpaste.com` | https://dpaste.com/4J5YXJ5XN.txt |
| `finances-horizon-distance-architects.trycloudflare.com` | 3 | `platform:trycloudflare.com` | https://finances-horizon-distance-architects.trycloudflare.com/dl/robrun-spoofer/RobRunSpoofer-v1.5.9-x64.zip |
| `dl.dropboxusercontent.com` | 3 | `platform:dropboxusercontent.com` | https://dl.dropboxusercontent.com/scl/fi/yqp8y3v4695qent56wn9a/SeraitsGame-Setup-1.0.0.exe?rlkey=7dzfoia9hpobrf2ani7x96b61&st=v2a3w5j8 |
| `min-responsibilities-characterization-grateful.trycloudflare.com` | 2 | `platform:trycloudflare.com` | https://min-responsibilities-characterization-grateful.trycloudflare.com/get/alore |
| `storage.googleapis.com` | 2 | `platform:storage.googleapis.com` | https://storage.googleapis.com/gts-files-2026/3fea1f0b-c532-4ccf-82f0-3f6b8c625b75/Mirwell_Express_Load314752.html |
| `download2294.mediafire.com` | 2 | `platform:mediafire.com` | https://download2294.mediafire.com/0ab4bsnyxzgg2nRmyikP8J3Wl8PPU8aaEDLhj2Q4qhhjzv_yvrRwiKtCl35vtnGU38mI00Rqa8TpvQeDIRlf9DURPhsHc3SRCaH_CCutmIgL5vBGCfelxATCaXZ9hkarl3OELYGYgyBxhyblqOD-q5fz5huxEDLgJkL5PJIl2xE/krd5eej1cse8u89/CrimsonMods.zip |
| `o2pfhd1towdxn.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://o2pfhd1towdxn.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `vogi44tbxx193n2.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://vogi44tbxx193n2.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `xjtvvn28k7bb7jsx.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://xjtvvn28k7bb7jsx.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `q4pjjlelmxwi.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://q4pjjlelmxwi.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `download2328.mediafire.com` | 1 | `platform:mediafire.com` | https://download2328.mediafire.com/54vq1q0y49qgSrfAs25PFgd3nXSBqzWVYnDK5GVc3eNJZKKn-2XfRmBwNpCNf21PYB-NNl27FnafS7skg8z4-caF158u5-EiGZZZ98P-Hi48s1uFfd7-xmdk1PHheP4HpVGxrzbqhd6S3AQqaKAJo3cqabiUW9oXfW5rK4QvYpA/abs24lzeftt55kf/CrimsonMods.zip |
| `kkzzgdc0uc1o.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://kkzzgdc0uc1o.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `86luzljunqtxp7vp.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://86luzljunqtxp7vp.s3.ap-northeast-1.amazonaws.com/SMBC.apk |
| `p5uspupjlh3l51.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://p5uspupjlh3l51.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `8gqr5e7vyc3v4vm.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://8gqr5e7vyc3v4vm.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `g5newadh2fu6jtsb.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://g5newadh2fu6jtsb.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `lieae2h63yte59.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://lieae2h63yte59.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `2norn6o7s288t.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://2norn6o7s288t.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `fzsapvpslhme8j.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://fzsapvpslhme8j.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `ucab1a5047e325e6d50d0033f157.dl.dropboxusercontent.com` | 1 | `platform:dropboxusercontent.com` | https://ucab1a5047e325e6d50d0033f157.dl.dropboxusercontent.com/cd/0/get/DN2KXYXNTFcOhz4XXA5QQkixb1TIDmwQCL82TT-7C69UWZHCqCJqz_iYqB7ngTG5764sbSv6epl3t46Ap6yeV3hSXNDKwdTZbKj_3yNbvreM2enp74YbIByaHiS5t3jPz1FKKa_Fwv6hmNYobDEsZOri/file?dl=1 |
| `yuyytbexr3d3pq.s3.ap-northeast-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://yuyytbexr3d3pq.s3.ap-northeast-1.amazonaws.com/SMBC.apk |
| `download1475.mediafire.com` | 1 | `platform:mediafire.com` | https://download1475.mediafire.com/p6rwk1a3tpbgR4Lk9ZikzAY2WJsFMwzNI4EBFBi1dEuNHjqIEXK9hSbLOHHM5NOiugir8Hw5ci3HZlOPxhe1PU5w-0EJya58qhrFwSMFSLH-vbITpalyP8XMArCSP_ukA65MzgBmabBIaEZ-kfFDUkbl6KgUVrpiZwSrQcmvWj_SvPtQHw/for2hlcs6qffhx5/2026-12_Saldo6AV6KP_Trans-77769703-Grupo4924.zip |
| `download1580.mediafire.com` | 1 | `platform:mediafire.com` | https://download1580.mediafire.com/3qkbiqa1hhagIxyJJWVdnP9Z5AVK10dPNyG1Eqh-cvJ9gYAP8PUWmNpOsCKmyv_Mtr0bUPYog9TTWuks9oUQmFe9fKH_Qb_zyrNB94sny4guzy_yz1N2g__mFDz7PdOSbpnZIxGIVoo1m6j4U_J3vwrmjLJKCApYxMlsSMCuhZJxeFg/lv37ufb3j1ot3n7/12-2026_Pend-YLFK2212_RegUF1DRefM86Y73.zip |
| `ei3z1n2ca2kc.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://ei3z1n2ca2kc.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `docs.github.com` | 1 | `platform:github.com` | https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-copilot-overview |
| `rr1krqu3s10ip3vn.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://rr1krqu3s10ip3vn.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `enbfxbx5o9aim6.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://enbfxbx5o9aim6.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `x2brnw13qpjo4c.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://x2brnw13qpjo4c.s3.ap-south-1.amazonaws.com/Oya7KmkUD7NU.apk |
| `npc2txsxp23zyii.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://npc2txsxp23zyii.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `6xio05cswqz4dl.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://6xio05cswqz4dl.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `48qi31o7wrj9i.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://48qi31o7wrj9i.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `0gceg2w8jb4hkgq.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://0gceg2w8jb4hkgq.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `nkm9of0zfzkc.s3.ap-south-1.amazonaws.com` | 1 | `platform:amazonaws.com` | https://nkm9of0zfzkc.s3.ap-south-1.amazonaws.com/e-challan.apk |
| `measuring-highlight-weeks-close.trycloudflare.com` | 1 | `platform:trycloudflare.com` | https://measuring-highlight-weeks-close.trycloudflare.com/get/robrun-spoofer |
| `download2345.mediafire.com` | 1 | `platform:mediafire.com` | https://download2345.mediafire.com/53hefpsxbf4gcGsKM0jU-kniMumnvq8T9GouFEXTK7W11BgTylUvLrx572g9iqjMAOC-iI_Py_oWD_M5_CRSqmrhM6MUwfYkMNvsmSsN1ouEAd0ip00234g-GUcpgiBe5yISq9VUTqHNW2bRK6gtLnWqEYnISIP0fHarAxNG7H4/fo5wbpexaqhh5w4/Cs2Menu.zip |
| `download1514.mediafire.com` | 1 | `platform:mediafire.com` | https://download1514.mediafire.com/jqps98ud02xg604p4EEgSh08TUN4JNwZwEUZz6pgKTKgzzI7YmbJlnDOq3WrcD5R_IOLm_xexKH_MV8z-OH6iyQJmQV8pZlbbtu5Xf15e66UhtLFdPCHFDBJqDraHUVk0qCw7Vs1TssHMx9pW2nj-fYt7ZEMCwBCnP73MnL7mdI/0244l1lymd4uemd/Mod_Pack_x64.zip |

_...and 42 more hosts._
