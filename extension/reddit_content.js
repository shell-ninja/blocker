// reddit_content.js - Blocker Isolated World Content Script for Reddit
// Pierces open Shadow DOM roots, forces mature content OFF and locked,
// blocks NSFW age-gate modals, and filters feed posts.

(function() {
  'use strict';

  const BLOCKED_SUBREDDITS = new Set(["07nsfw", "07teengirls", "08teen", "08teensgw", "1200isfineiguessugh", "1819gw", "18_19", "18_22", "18above_roleplay", "18nsfw", "2000ccplus", "2006_pussy", "2006girl_gone_wild", "2007gw", "2008beautiesgw", "2008girlsgw", "2008gonewild_", "2008nsfw_", "2booty", "2busty2hide", "2chicks1dick", "2for1", "3dhentai", "3dporncraft", "3dpornwithsound", "3porn_edits", "3someinindia", "3somesandmore", "40_to_50_gone_wild", "40plusgonewild", "40something", "50_60plus_milfs", "50plusgw", "60andsexy", "60fpsporn", "60pluswomen", "90stits", "a_cups", "aa_cups", "abcdtits", "abdl", "abellaanderson", "abelladanger", "abigaiilmorrisfan", "abnormaltits", "abrathatdoesntfit", "abv", "accidentalcuminmouth", "accidentallyruinedcum", "accidentaltext", "actuallyhugecumshots", "actualyuri", "addicted_to_ass", "adorable_girls", "adorablebdsm", "adorablenudes", "adorableporn", "adrianachechik", "adriarae", "adultanimatedgifs", "adultchat_r4r", "adultcontentcreators", "adultneeds", "adultshowoffs", "affairs", "africanbootymeat", "afrobull", "afrodeviant", "afrodisiac", "afroqueens", "again_again_cum_", "agegap", "agegapgonewild", "agegapoldyoungnsfw", "agegappersonals", "ahegao", "ahegao_irl", "ahegaogirls", "ahegaohardcore", "ahegaos", "ahmedabadgonewildddd", "ai_porn_gallery", "ai_taboos", "aigennsfw", "aigirlfriend", "aigirls", "aika", "aiporn", "aipornbabes", "aipornhub", "aipornhubvideo", "aipornvideohub", "airplanenudes", "airtight", "aiuncensored", "ajelqforyou", "alahnalyy", "alasjuicy", "albertagirlsgonewild", "alexapearl", "alexis_fawx", "alexisfawx", "alinalopez", "alisai", "alison_tyler", "allamateurwomen", "allcuckoldporn", "alldayfucknsfw", "allgirls_nsfw", "allhairy", "allthewaythrough", "allwifesharingmemes", "alphamaleporn", "alt_goth", "altarofvenus", "altboobworld", "altfucking", "altgirls", "altgirlsblacked", "altgonewild", "altyiff", "alyxstar", "amateur", "amateur_couples_share", "amateur_doggy_style", "amateur_latinas", "amateur_milfs", "amateur_pegging", "amateurbbcsluts", "amateurbbw_gonewild", "amateurblowjobss", "amateurbritish", "amateurbrits", "amateurcontent", "amateurcouplesrealsex", "amateurcuck", "amateurcumsluts", "amateurfeets", "amateurgapers", "amateurgaypornnsfw", "amateurhalloffame", "amateurhomeporn", "amateurnude", "amateuroral", "amateurpegging", "amateurporn", "amateurporngw", "amateurs", "amateurs_com", "amateursdoingit", "amateursgirlsporn", "amateurslutwives", "amateursreal", "amateurwifesonly", "amature_braces", "amazing_black_boobs", "amazingcurves", "amazingtits", "amazonposition", "amifuckworthy", "amihot", "amihotaf", "amihotsfw", "amyanderssen", "anadearmas", "anal", "anal_gifs", "anal_missionary", "analcreampiegifs", "analcreampieplunge", "analcreampies", "analdaily", "analgape", "analgapesluts", "analgonewild", "analgw", "analhentai", "analonlylife", "analsquirt", "analstretching", "analvidz", "ananals", "androidnsfwgaming", "angelawhite", "angelyoungs", "angie_faith", "angrydragon", "animations_nsfw", "anime_porn", "anime_random", "animeaiporn", "animearmpits", "animebodysuits", "animebooty", "animefeet", "animefeets", "animegirlsandthongs", "animelegs", "animelingerie", "animemidriff", "animemilfs", "animeplot", "animepussies", "animepussy", "animetitties", "anissakate", "anjelica_ebbi", "anklesocksnsfw", "annabellpeaks", "annabelreddxxx", "annaralphs_", "anyaolsen", "anyataylorjoy", "anything_goes_nsfw", "anytimesex", "aothentai", "araara", "araararoleplay18plus", "arabelleraphael", "arabicxxx", "arabsexporn", "areolas", "areolasgw", "areolaslips", "argentinagw", "argnsfw", "arialee", "arianamarie", "ariellaferrera", "arigameplays_1998", "arizonabaddies", "arizonagirls", "arizonaswingers", "arknuts", "armpitfetish", "armpitsgonewild", "armpitvoyeur", "armsupporn", "art_of_nudes", "artgw", "artificialnsfw", "artistic_hentai", "artnude", "asaakira", "ashe_maree", "ashleyadams", "ashleyalban", "asian_angels", "asian_baddies", "asian_creampies", "asian_gonewild", "asian_hub", "asian_sexdoll", "asian_tits_and_pussy", "asianactresses", "asianamericanporn", "asianbbcaddicts", "asianblowjobs", "asianccs", "asianchicksbigdicks", "asiancumdumpsters", "asiancumsluts", "asiancuties", "asianfeet", "asianfetish", "asianfitgirls", "asiangirls4whitecocks", "asiangirlsbeingsexy", "asiangirlsblackcocks", "asiangirlswhitecocks", "asianguysnsfw", "asianhottie_nsfw", "asianhotties", "asianincestporn", "asianinvasion", "asianmadness", "asianmassageporn", "asianmilf_gonewild", "asiannsfwworld", "asianobjects", "asianporn", "asianpornin15seconds", "asianpornstars", "asianpussyass", "asiansadmirer", "asiansdaily", "asiansgoneerotic", "asiansgonemild", "asiansgonewild", "asiansgonewild30plus", "asiansinpublic", "asiansissification", "asianslovewhitecocks", "asiantiktokgirls", "asiantrapz", "asianwifes", "asianxxxworld", "askdickpic", "askdrugs", "askgaymen", "askredditafterdark", "askredditnsfw", "askwomenadvice", "ass", "ass_and_feet", "ass_cheeks", "ass_in_panties", "ass_pussy_feet", "assbootybutt", "assclap", "asseatingonly", "assgazer", "assgirls", "asshole", "asshole_closeup", "assholeappeal", "assholebehindthong", "assholefeet", "assholegonewild", "assholegw", "assholeshd", "assholewinking", "assinathong", "assinpanty", "assinthong", "assjob_", "asslick", "assloverss", "assmasterpiece", "assontheglass", "asssophat", "assspreadvids", "asstastic", "assthatlookgood", "asstomouth4", "asstopussy", "assupbj", "assupfacedown", "assvegas", "athleticbabes", "athleticgirls", "atlantar4r", "augustames", "aunaturalladies2", "aussiegf_oc", "aussiegirls", "aussieporn", "australiannsfw", "authenticsextapes", "autumnfalls", "avaaddams", "avanicks", "avatarhentai3", "average_girls_nude", "averageanimetiddies", "averagedickpics", "averagegirls", "averagemomsnsfw", "averagepenis", "averagewife", "awaitingcum", "awesomepublicnudity", "awesomeshemales", "awesometransgirls", "azgonewild", "azhotwife", "azurelane", "azurlewd", "b_cups", "babes", "babesdirectory", "babeshot", "back2blackxxx", "backdimples", "backdoorbeauties", "backseatporn", "backshotpov", "backshotsfrombbc", "backshotssxxx", "backview", "badandboujeebitches", "baddie", "baddiewithafatty", "baddragon", "baddragonfun", "baddragongirls", "baddragontrainers", "badgirlsfromearth", "bailey_brooke", "baldursgater34", "ballbusting", "balls", "ballsdeepandcumming", "ballsdeepthroat", "bambisleep", "bananatits", "bangalorecouples", "bangaloregw", "bangaloregwild", "bangaloresluts", "bangladeshgonesexy", "bangmybully", "bannedyoutube", "baramanga", "barbieacademy", "barbiespussy", "barebackgayporn", "barebody", "barelylegalchicks", "barelylegalguys", "barelylegalsex", "barelylegalteens", "barelylegalteensgw", "barelylegalteensluts", "bathing", "bathroomsex", "bathtimegw", "bayirdomuzlari", "bbc_hotwife", "bbc_sissycaptions", "bbcaddicts", "bbccheatingcuckolding", "bbccuckolding", "bbcfemboys", "bbcforsissiebottoms", "bbcinwhitewives", "bbclust", "bbcparadise", "bbcsimps", "bbw", "bbw4bwc", "bbw_chubby", "bbw_dildo", "bbw_heaven", "bbwaddict", "bbwanal", "bbwass", "bbwbaldpussy", "bbwbible", "bbwbigasses", "bbwboobsandbellies", "bbwbutthole", "bbwdoggy", "bbwfeet", "bbwfication", "bbwgonewild", "bbwgw", "bbwhardcore", "bbwinnies", "bbwnudists", "bbwperfection", "bbwpussys", "bbws_worldwide", "bbwselfies", "bbwsoftworld", "bbwthongs", "bbwtits", "bbwvideos", "bbwwap", "bdsm", "bdsm_smiles", "bdsmcommunity", "bdsmdiy", "bdsmerotica", "bdsmgw", "bdsmnorestriction", "bdsmpersonals", "beachnymphs", "beachvoyeurism", "beardsandboners", "beast_club", "beast_love", "beastierp", "beautifulandnaked", "beautifulbaldpussy", "beautifulbutt", "beautifulchastity", "beautifulfemales", "beautifulindianwomen", "beautifulpenis", "beautifulpussy", "beautifulstarfish", "beautifultrans69", "beautifulwomenfitness", "beautyblacks", "bedroomboobs", "beefcurtains", "beforeafterbreeding", "beforevsafter", "beggingtobeused", "behindgonewild", "behindthatthong", "belledelphinegotwild", "bellissima", "bellybuttons", "bellybuttonworld", "bellyexpansion", "bendygirls", "bengali_bomb", "bengalicelebs", "bengalisgonewild", "bengaliwife", "benzodiazepines", "berrypatchnsfw", "best_gingers", "bestamateurcumshots", "bestbigbreasts", "bestcumshotshere", "bestebonyporn", "bestgirlsgonewild", "besthentaifeet", "bestsquirt", "besttits", "betasafeheaven", "betawomen", "bfatirl", "bi_kink", "bibullcock", "bicheatingcuckold", "bicockbros", "bicuckold", "bicurious_sucking", "bicuriousdads", "bicuriousgaychat", "big_brown_women", "bigandmuscular", "biganimetiddies", "bigareolalover", "bigareolas", "bigareolasonly", "bigasiancock", "bigass", "bigassaltgirls", "bigassasiancamgirl", "bigasses", "bigasstitslatinaporn", "bigbellies", "bigbelliesandhangers", "bigblackasses", "bigblackcocks", "bigbooblife", "bigboobsclub", "bigboobsgonewild", "bigboobsgw", "bigbootiesgonewild", "bigbootygothiccgf", "bigbootyhoes", "bigbootyporn", "bigbrothernsfw", "bigbrownareolas", "bigbrownassholes", "bigbuttamateurs", "bigbutts", "bigclit", "bigclitmasterbation", "bigcockscumming", "bigdarkareolas_", "bigdickaddicts", "bigdickgirl", "bigdickgothgirls", "bigdickjoy", "bigdicklovers", "bigdickproblems", "bigdickwhitedudes", "bigebonydsls", "bigfaketits", "bigfeetgirls", "bigger", "biggerthanherhead", "biggerthanhertorso", "biggerthanyourbfs", "biggerthanyouthought", "biggirlsgonewild", "biggothboobs", "bigguybutts", "bigindian_dick", "bignaturaltitties", "bignipples", "bigonemild", "bigonewild", "bigpussy", "bigsoftcock", "bigtiddygothgf", "bigtiddygothgirls", "bigtitsadmirer", "bigtitsandmilkers", "bigtitsbigareolas", "bigtitsbutclothed", "bigtitsdoggy", "bigtitsheaven", "bigtitsinbikinis", "bigtitsinonepieces", "bigtitsmallnip", "bigtitsmommy", "bigtitsriding", "bigtitssmalltits", "bigtitswithbush", "bigtittyclub", "bigtittygothgf", "bigtoysinbigholes", "bigwhitecockaddicts", "bigwhitecocksmatter", "bikini", "bikini_milfs", "bikinibodies", "bikinibridge", "bikinis", "billieeilishgw", "bimarriedmen", "bimbo", "bimbo_pornstars", "bimbocumsluts", "bimbofetish", "bimbofication", "bimbohentai", "bimbolovers", "bimbosissydolls", "bimbowhore", "bimengonewild", "bisexualfantasy", "bisexualhentai", "bisexy", "bitchboy4bbc", "bitchsissies", "biwomendirtychat", "blackanal", "blackandwhitenudes", "blackass", "blackasslovers", "blackbabymaking", "blackballed", "blackboobs", "blackbootyshaking", "blackcelebrity", "blackchicksblackdicks", "blackchickswhitedicks", "blackcloverhentaii", "blackcock", "blackdick_whitepussy", "blackdildos", "blacked", "blacked_gw", "blackedhentaiandrp", "blackedpawgs", "blackgaybooty", "blackgirlsbubblebutts", "blackgirlscentral", "blackgirlskissing", "blackgirlsmagic", "blackhentai", "blackmailers", "blackmale", "blackownedsissies", "blackpornlegends", "blackpornlife", "blackpornmatters", "blacktitties", "blacktittyworld", "blacktowhite", "blacktwinks", "blackwomanporn", "blackworldorder", "blackxxxx", "blairwilliams", "blakeblossom", "blancnoir", "bleach_hentai", "bleached", "bleached_hentai", "blonde", "blonde_bombshells", "blondebj", "blondepawg", "blondesinblue", "blouselesssaree", "blowbang", "blowjob", "blowjob_inthepose", "blowjobaddict", "blowjobgirls", "blowjoblovers", "blowjobs", "blowjobsallday", "blowjobsandwich", "blowjobthots", "bluearchivensfw", "blueballrelief", "bmoviebabes", "bnwo2050", "bnwo_captions", "bnwobsessed", "bodypaintnsfw", "bodyperfection", "bodyshots", "bodystockings", "bodysuit", "bodyswap", "bodywriting", "bois", "bokunoeroacademia", "bollyarm", "bollywooduhqonly", "boltedonasians", "boltedonbooty", "boltedonlips", "boltedonmaxed", "boltedontits", "bondage", "bondageblowjobs", "bonermaterial", "bonersinpublic", "bonnieblueof", "bonnierotten", "bonygirlsnsfw", "boobbounce", "boobgifs", "boobies", "boobpicrequests", "boobs", "boobsandboobs", "boobsandtetasnsfw", "boobsandwich", "boobsbar", "boobseclipse", "boobsglory", "boobsinframe", "boobsmotel", "boobspussyass", "boobsqueens", "boobstitsclub", "boobtease", "bookscirclejerk", "booty", "booty_lovers", "booty_queens", "bootyinthong", "bootypetite", "bootyqueens", "bootyshorts", "boredandignored", "boredmoms", "borednignored", "bostonr4r", "botchedsurgeries", "bottomlessthroat", "bottomsbusting", "bottomscumming", "boudoir", "bouncingout", "bountifulblackgranny", "boypussy", "boysgonewild", "boyshorts", "boysinskirts", "boyswithabs", "bra", "braceface", "bracesporn", "brahub", "braless", "bralessforever", "bralessinmotion", "bralesstease", "bralesswoman", "brandilove", "brandilovenew", "brapeeking", "brasiieirasgostosas", "bratlife", "break_yo_dick_thick", "breakingtheseal", "breastaculars", "breastexpansion", "bredsluts", "breedablepetgirls", "breedabletrap", "breeding_creampie", "breeding_her", "breedingbbw", "breedingcaptions", "breedingfamilys", "breedinghotwives", "breedinglab", "breedingmaterial", "breedingr4r", "breedmedaddy", "brgonewild", "bridgetteb__", "brisbanensfw", "brisgonewild", "britishcelebritybabes", "britishnaughtybits", "britneyamber", "brokenbabesisback", "brokenboys", "brokenwomen2", "bronlyfans", "brookemonkthesecond", "brooklynchase", "brosispov", "broslikeus", "brownchickswhitedicks", "browngirls_", "brownhotties", "brunette", "brunette_vixens", "bubblebutts", "bucketpussy", "bukkake", "bukkake_before_after", "bulges", "bulgesandundwear", "bullypie", "bum_bum", "bunnygirls", "burstingout", "bushandboobs", "bushbabes", "bushfrombehind", "bushlovers", "bussyfemboys", "busty", "busty_asians", "busty_girls", "bustyaibabes", "bustyasians", "bustyasses", "bustychubbymilf40gw", "bustycuties", "bustyfit", "bustygirlsonly", "bustyisraeliiigirls", "bustymom", "bustynaturals", "bustypetite", "bustyqueens", "bustyslut", "bustyteenssex", "butt", "butterfacefemale", "butterflylabia", "butterflywings", "buttfloss", "buttholeandfeet", "buttholesonly", "buttplug", "buttplug_amateur", "buttplugsarefun", "buttplugwife", "buttsandbarefeet", "buttsex", "buttsgonewild", "buttsharpies", "buttstuffwhilefucking", "buttwalk", "bwc", "bwc4bbw", "bwcbigwhitecocks", "cadeymercury", "cagedandfucked", "calgarygonewildagain", "californiaswingers", "calisissies", "calvinkleingirls", "cameltoe", "cameltoeoriginals", "camgirls", "camshows_", "camsoda", "canada_gonewild", "candidpiercedpokies", "cannacuties", "captiondegenerates", "captionsoncommand", "carblowjob", "cardiandnicki", "cardibof", "caribbeangirls", "carolinahotwives", "carsexporn", "cartoon_porn", "cartoondrawnmilfs", "cartoonporn", "cartoonporn_ai", "cartoonporncomics", "cassidybanks", "cassie0pia", "casualdicktouching", "casualjiggles", "casualnudity", "casualtexasnsfw", "cat_girls", "catboys", "catgirls", "caught_in_public", "caughtinpublic", "caughtnsfw", "caughtxxxpublic", "cedehsgifs", "cei", "ceicaptions", "celebbattles", "celeblbds", "celebnipplesuck", "celebnsfw", "celebnsfws", "celebnudedebut", "celebrities", "celebrity_cleavage", "celebrity_pussy", "celebritybelly", "celebritybutts", "celebrityfeet", "celebritymilfs", "celebritypenis", "celebritypokies", "celebs", "celebsbootytreasure", "celebsbr", "celebscenes", "celebsgw", "celebsintights", "celebsnaked", "celebsnl", "celebsofcolornsfw", "celebsph", "celebsphnsfw", "celebswithpetitetits", "celestialbabes", "cellulite_gw", "censoredfetish", "censoredforbetas", "censoredforfeet", "censoredloserporn", "centaurgirls", "cfnf", "cfnm", "cfnm_strippers", "chainsawman34", "chanelpreston", "changingrooms", "characterai_nsfw", "charlidamelio654", "chastity", "chastitycouples", "chastitycuckolding", "chastitycum", "chastityhentai", "chastityorgasms", "chastitytraining", "chatgptnsfw", "chaturbate", "chaturbates", "chavsgalore", "cheapwhore", "cheating_kink", "cheatingcaptions", "cheatingporn411", "cheatingpov", "cheatingsnaps", "cheatingsneakysluts4u", "cheatingwives", "cheeksupbellydown", "cheeky_panties", "cheerleadersgw", "chennaigw", "cheriedeville", "chesthairporn", "chicagor4r", "chicagoslutclub", "chicasenlenceria", "chickflixxx", "chickswearingchucks", "chickswholovecum", "chickwithdick", "chiisaihentai", "chinesegonewild", "chiveunderground", "chloe_lamb", "chokeherslapher", "choker", "cholansfw", "chooseapornstar", "christiangirls", "christymack", "chubby", "chubby_bbw", "chubby_gw", "chubbyamateurpussy", "chubbyasians", "chubbybbwsluts", "chubbybreeders", "chubbydudes", "chubbygirlsgw", "chubbygothgirls", "chubbyish", "chubbynerdsgw", "chubbypornstars", "chubbypretzels", "chubbyslutwives", "chubbystonerchickz", "chubbytummies", "chubbywomen", "church_wife", "churchmilf", "churchofbooty", "churchofmen", "churchwife", "cigarettes", "cigars", "cinna_brit", "clappingdemcheeks", "classass", "classy_asses", "classypornstars", "classysexy", "cleavage", "cleavage2", "cleavageappreciated", "clit_rubbing", "clitsandvulvasonly", "clittorturee", "clopclop", "closeupanalsex", "clothedbbw", "clothedbutslutty", "clothedcurves", "clothedforprejacs", "clothedpreggo", "clothedteasing", "clothedtitfuck", "clothesonsex", "cloudblowersonly", "clowngirls", "clownnsfw", "clubmilfs", "cncfreaks", "cocaine", "cocaineandchat", "cocainegonewild", "cocainehornyxxx", "cock", "cockcumoncock", "cockdoula", "cockheadlovers", "cockkisses", "cockmilking", "cockoutline", "cockrings", "cocksizematters", "cocktoobigforher", "cockwarming", "cockworshiping", "cocolovelockx", "coffeegonewild", "coffeegonewilder", "cokeh0ess", "collared", "collegeamateurs", "collegeboys", "collegecravefans", "collegefuckdoll", "collegensfw", "collegesluts", "colombiancamgirls", "coloradosex", "coloradosluts", "coloradoslutsgw", "coloradoswingers", "coloradowhores", "colorsofboobs", "colouredhairwomenporn", "commandotwerkin", "complexionexcellence", "condomsgonewild", "confesiones_intimas", "confesionescachondas", "confessionsgonewild", "confidenthentai", "confidentlynaked", "connie_carter", "consentacles", "contentclubhouse", "cornudos", "corruptionhentai", "corsetsnsfw", "corychase", "cosplaybabes", "cosplaybutts", "cosplaycharacters", "cosplayfeet", "cosplayforeveryone", "cosplaygirls", "cosplaygirlsnsfw", "cosplayhq", "cosplaylewd", "cosplaynation", "cosplaynsfw_", "cosplayonoff", "cosplaypornvideos", "cosplaytiddies", "cougar", "cougars_and_milfs_sfw", "cougarsforcubs", "cougarvids", "countrygirls", "countrygirlsgonewild", "countrysluts", "couplekissing", "couples_gw", "couples_watch_our_sex", "couplesamateurporn", "couplesfemdom", "couplesgonewild", "couplesgonewildchubby", "couplesgonewildplus", "couplesmasturbating", "couplesporn", "coveredincum", "cowgirlriders", "cowgirls", "cowgirlsgonewild", "creaming", "creampie_porn", "creampiecleanup", "creampieflowingout", "creampiematerial", "creampiepanties", "creampies", "creampiesurprise", "creamy_pussys", "creamysquirts", "crimescene", "croptopgirls", "croptophandshigh", "crossdress_expression", "crossdresser_closet", "crossfitgirls", "crotchlesslingerie_gw", "cruelcaptions", "cruiser4r", "cruiseshipgw", "cuckedbyfriends", "cuckhumiliation", "cuckold", "cuckold__", "cuckold_nsfw_", "cuckoldbwc", "cuckoldcaptions", "cuckoldcheating", "cuckoldcomics", "cuckoldcommunity", "cuckoldcumswatching", "cuckoldhumiliation", "cuckoldkerala", "cuckoldparadise", "cuckoldpsychology", "cuckoldsearchingbull", "cuckoldstories2", "cuckoldswingers", "cuckoldverified", "cuckoldwifebreeding", "cuckoldwifeclub", "cuckoldxo", "cuckquean", "cuckqueancaptions", "cuckqueancommunity", "cuckqueanhentai", "cuckqueanporn", "cuddlesandhentai", "cuffed", "culonasmexicanas", "culosdemexicanas", "cultofthefranklin", "cum", "cum_covered_fucking", "cum_kissing", "cum_on_tits", "cumbonus", "cumcannonaddicts", "cumcausescum", "cumclap", "cumcoveredcuties", "cumcovereddeepthroat", "cumcoveredsluts", "cumdislike_gagoncum", "cumdumpsters", "cumeatingcuckold", "cumeatinginstructions", "cumfast", "cumfetish", "cumfilledcumsoaked", "cumfilledholes", "cumflation", "cumfromanal", "cumglazed", "cumgoddess", "cumhaters", "cumhentai", "cuminhair", "cuminsideme", "cumintheair", "cumkisssing", "cumlube", "cumminginpublic", "cummingonfigurines", "cummingonwomen", "cumonbras", "cumonclothes", "cumonherpanties", "cumonkisses", "cumonperfecttits", "cumonsoles", "cumontongue", "cumontrimmedpussy", "cumportraits", "cumrades", "cumsauce", "cumshotconnoisseurs", "cumshotgifs", "cumshots", "cumshotselfies", "cumsluts", "cumswallowing", "cumswallowingmovies", "cumswap", "cumtubetoy", "cumvulcan", "cumwalk", "cunnilingus", "cuntsworshipkings", "curvage", "curvedcock", "curvy", "curvybutt", "curvychicks", "curvywhitegirls", "cutcocks", "cutecore", "cutefutanari", "cutegirlsfarting", "cutegirlsgw", "cutegirlsinpanties", "cutegothgirls", "cuteguybutts", "cuteguys", "cutelesbians", "cutelittlebutts", "cutelittletits", "cutemodeslutmode", "cuteonlyfans", "cutesissycaptions", "cuteteasinggirls", "cutevsslut", "cutiesandbooties", "cutiesasian", "cutiesteen", "cyberpunk2077_r34", "cyberpunknsfw", "czskkurvy", "dad4daughter", "dadbod", "daddieslittlebae", "daddieslittleprincess", "daddy", "daddy_issues_", "daddydaughterdates", "daddyincestfantasy", "daddypics", "daddys_broken_toys", "daddyschoolforgirls", "daddysdarkfiction", "daddyslilgirl", "daddyslittlegirlz", "dadsandboys", "dadsgonewild", "dadwouldbeproud", "dailybra_and_panties", "dailydirtychat", "dailysextingr4r", "daisystone", "daisytaylorxxx", "dallasfreakz", "dandadannsfw", "dangleandjingle", "danidaniels", "danmarknsfw", "daresgonewild", "dark_nipples", "darkangels", "darkartwork", "darkasshole", "darkdisneyai", "darkjokes", "darksideplayground", "darwinawards", "datbuttfromthefront", "datgap", "daughtersfordads", "daughterswap_com", "daughtertraining", "dcnsfw", "ddlcrule34", "ddlg", "ddlg18plus", "ddlg_nsfw", "ddlg_porn", "death_by_snusnu", "deathbysnusnu", "deep_anal", "deepthroat", "deepthroattears", "deewilliams", "defeatedhentai", "degradedslutr4r", "degradethispig", "degradingholes", "dekaihentai", "delhi_g_wild", "delhi_gonewild", "delhigays", "delhigone_wild", "demeyesdoe", "demonmikaaa", "demonslayer34", "deniedgirls", "denvergw", "derpixon", "desi_gw", "desiadultfusion", "desiassspread", "desibbwrand", "desibhabhichudai", "desiboobies", "desicelebhub", "desicocks", "desidesire", "desidesireconfession", "desiexhibitionistgw", "desigonewild", "desihottiesgw", "desihotwivesgfs", "desiindiansex", "desimalluthundlokam", "desimomgonewild", "desinsfwsubs", "desislimnstacked", "desislutgw", "desistree", "desitharra", "desiwhorewife", "desiwifepublicgw", "desperatewhoress", "deusasbrazil", "deutsche_nsfw_nudes", "deutschensfw", "deutscheriemen", "dfwcasualencounters", "dfwhotwife", "diamondjackson", "dick", "dickgirls", "dickpicrequestv2", "dickrate", "dickslips", "dicksonbabes", "dildo", "dildo_pov", "dildolovingwomen", "dildothreesomes", "dildoxxx", "dilf", "dillion_harper", "dillionharper", "dirty_bbw", "dirtychatpals", "dirtyconfession", "dirtygaming", "dirtygirls2", "dirtyhardcoreporn", "dirtykikroleplay", "dirtymainstreamporn", "dirtypantylovers", "dirtypenpals", "dirtypens", "dirtyphr4r_", "dirtyr4r", "dirtyredditchat", "dirtysmall", "dirtysnapchat", "dirtytalkporn", "dirtytex", "disney_nsfw", "disney_sluts", "disneyporn", "distension", "dl_hood_ninja", "dlah", "dm_dickpics", "dnd_nsfw", "doggyandhairpulling", "doggystyle", "doggystyle_nsfw", "doggystyleallday", "doggystyleposition", "doggystylepov", "doilookhot", "doingsluttythings", "dollylittle", "dollywinks", "domesticslave", "dominantwomen", "dominated", "dominatrix", "dommes", "dommeslatinas", "doubleanal", "doublebarrel", "doubledildos", "doublefacial", "doublevaginal", "doujinshi", "downblouse", "dp_doublepenetration", "dph", "draculabiscuits", "dragonballnsfw", "dragonmaidnsfw", "drawmensfw", "dreamjobs", "dressedandfucked", "dressedandundressed", "dressing_room", "dresstwerk", "drinkingmilk", "drippingwetpussy", "droolfetish", "dross", "drugsarebeautiful", "drunkdrunkenporn", "dualipagw", "dumptruckbootys", "dutchgonewild", "dxm", "dyke", "dykeconversion", "dykesgonewild", "easterneurocumsluts", "easykarma4you", "eating_pussy_gifs", "ebony", "ebonyadmirer", "ebonyamateurs", "ebonybaddiez", "ebonyblowjobworld", "ebonyboobs", "ebonycameltoe", "ebonycumfaces", "ebonycuties", "ebonydivas", "ebonyfeet", "ebonygirls", "ebonygrool", "ebonyhomemade", "ebonypussylover", "ebonypussyonly", "ebonythroatqueens", "ebonytslovers", "ebonywap", "ecchi", "edenivyxx", "edgetogether", "edging", "edgingtalk", "ediblebuttholes", "ediblevagina", "egamergirl", "egirl", "egirlfeet", "egirls", "egurls", "egyptianbeauty", "eldenrule34", "electronic_cigarette", "elegantr34", "elfhentai", "elitefemale", "elitefemboy", "elitehandjob", "elitetransgirls", "elitetransporn", "elizaibarra", "ella_hollywood", "ellaknox", "ellieeilish", "ellienovax", "elsajean", "elsas", "embarrassedhentai", "emily_lynne", "emilybloom", "emilywillis", "emmahix", "emoaltfashion", "emogirls", "emogirlsfuck", "emogirlsfucking", "emogirlsgw", "emogothstyle", "enbylewds", "encouraged_bi", "engorgedveinybreasts", "engorgedveinyswollen", "enhancedfucktoys", "equallytopless", "erasernipples", "erectshemales", "erinashford", "erojapanese", "erotic", "erotica", "eroticart", "eroticauthors", "eroticbutnotporn", "erotichypnosis", "eroticliterature", "eroticmassage", "ersties", "esperanza_gomez", "esposashotwife", "evaelfie", "evalovia", "evanotty", "everythinggooncaption", "evesweetxxx", "evgeniatalanina", "evilruinedorgasms", "exhibitionistfun", "exhibitionistgirl", "exhibitionisthotwife", "exhibitionistsex", "exibicionismo_", "exotic_women", "expansionhentai", "expectedtity", "exposedinpublic", "exposesissies", "extramile", "extrasmall", "extremefetishes", "extremelyhairywomen", "extremepussypumping", "exxxchange", "eyecontactpov", "eyerollorgasm", "f4m1", "faceandcock", "faceandtits", "facedownassup", "facefuck", "faceofpain", "faceratings", "faces", "facesgw", "facesitting", "facesittinghub", "facesittinglovers", "facialexpression", "facials", "fagsandalphas", "fairestofthemall", "faithordway", "fakeboobs", "fakebootyfans", "fakecartridges", "family101", "fansly", "fansly_advice", "fansly_girls", "fanslyassqueens", "fanslyfriends", "fanslyhoes", "fanslynewbies", "fantasticbreasts", "fantasticfacials", "fantastictrans", "fantasygirls", "fantasygirlsnetwork", "fapdeciders", "farmgirls", "fascistmisogynyfather", "fastcummers", "fastsexting", "fat", "fat_fetish", "fatasslovers", "fatassonly", "fatbootyandsoles", "fatcheeksntiddies", "fatehentai", "fatguysfuckinggirls", "fathangers", "fatpussyinpanties", "fatpussylovers", "fatwomenlove", "fauxbait", "fawgs", "fayereagan", "fbb_nsfw", "feederism", "feedingoncum", "feedism", "feet", "feet2000s", "feet_nsfw", "feet_queens", "feetadmirers", "feetcasual", "feetfuckers", "feetgooned", "feetinyourface", "feetishh", "feetloversheaven", "feetpicsbuyerandsell", "feettoesandsocks", "femalebuttsniffers", "femalechastity", "femaleedging", "femalefeet", "femalefittofat", "femaleinferioritycap", "femaleorgasmdenial", "femaleorgasmporn", "femaleparadise", "femalepov", "femalesgangbang", "femboy", "femboyandfutahentai", "femboybdsm", "femboybussy", "femboycum", "femboyfashion", "femboyfeetpics", "femboyfemdom", "femboyfuckdolls", "femboyfutacoalition", "femboyhentai", "femboyhookup", "femboyrape", "femboyrphentai", "femboys", "femboys4real", "femboyschastity", "femboyseduction", "femboysftm", "femcock", "femdom", "femdom_chastity", "femdom_gifs", "femdomandpegging", "femdomasians", "femdomcaptions", "femdomcommunity", "femdomcreampie", "femdomdenial", "femdomfeet", "femdomgonewild", "femdomhandjob", "femdomhentai", "femdomhumiliation", "femdompersonals", "femdomselfies", "femdomsph", "femdomwithoutpegging", "feminization", "femmesdefrance", "femxeno", "femyiff", "feral_yiff", "feraladdiction", "feralpokeporn", "festivalslut", "festivalslutsgonewild", "fetish", "fetishbabess", "fetishjav", "fetishlife", "fetishwantads", "ffm", "ffmfantasy", "fictionalbabes", "fights", "filipinahub_", "filipinapinaynsfw", "filthyfuckingsluts", "finalfantasy_rule34", "finalfantasynsfw", "findom", "findthatpornstar", "fingeredfrombehind", "fingerherass", "fingering", "fingeringinpublic", "finishonher", "finnishwhores", "fire_emblem_r34", "fireemblemwaifus", "fishnets", "fishnetsgw", "fisting", "fistingporn", "fit_babes", "fit_oddsandends_7549", "fitandnatural", "fitblackgirls", "fitdrawngirls", "fitgirls", "fitgirlsfucking", "fitmodels", "fitnakedgirls", "fitnessteen", "fittingroomnsfw", "flashing", "flashingandflaunting", "flashinggirls", "flashingmilfs", "flatchested", "flatchested18", "flatchesthentai", "flatchests", "flatties", "fleshlight", "fleshlighters", "fleshlightporn", "flexiblegirls", "floridahookups", "floridar4r", "floridaslutsnsfw", "floridaswingers", "fnafhentai", "fnafpornrp", "fnia_", "foodinbutt", "foot_island", "foot_jois", "footfetish", "footfetishcuckold", "footfetishtalks", "footjob", "footjobcum", "footsniffing", "foottalk", "footworship", "forcedbreedinghentai", "forcedcreampie", "forcedcreampies", "forcedfeminization", "forcedintimacy", "forcedorgasms2", "foreskin", "foreskinnygirls", "foreverteens", "fortnitensfw", "fortnitepornonly", "fortyfivefiftyfive", "freakysnap_nsfw", "freckledgirls", "freckledredheads", "free_nude_karma", "freeballing", "freejizz", "freeonlyfanspromotion", "freethenipplepics", "freeuse", "freeusefamilyincest", "freeusefantasy", "freeusefonm", "freeusehentai", "freeusemilf", "frenchgonewild", "frenchmaid", "frenchnsfwgirls", "frenulumbjs", "freshfromtheshower", "fridaynightfunkinporn", "friendlyfirecum", "friendsgonewild", "frierennsfw", "frogbutt", "frogbutt_", "frombelowview", "frottingcommunity", "ftmporn", "ftmspunished", "ftvgirls", "fuckdoll", "fuckedandfilledasses", "fuckedstupid", "fuckfest_delhi", "fuckingfascists", "fuckinglikecrazy", "fuckingmachines", "fuckingpanties", "fuckingtweakersthe2nd", "fuckmachine", "fuckmywife", "fuckoutdoors", "fucktitles", "fucktoyfactory", "fullbackpanties", "fullfrontalmalenudity", "fullporncomics", "fullyhilted", "funnyjav", "funpiece", "funsized", "funsizedasian", "funwithfriends", "fupaluv", "furryfemboy", "furryonhuman", "furryporn", "furrypornheaven", "furrypornsubreddit", "furryrp", "fursuitsex", "futaai", "futacaptions", "futacum", "futadomworld", "futanari", "futanari_comics", "futanarigifs", "futanarihentai", "futantr", "futaonfemale", "futaroleplaypalace", "futatrap", "fuzzypeeks", "fwatchingmm", "fwb_losangeles", "gabbiecarter", "gag", "gag_puke", "gagged", "gaggingwhores", "galjav", "gamedaygonewild", "gameovergirls", "gangbang", "gangbangchicks", "gangbangcreampiexxx", "gangbanghardcore", "gangbanghentai", "ganyunsfw", "gape", "gapedholes", "garterbelts", "gawkgawkgawk", "gay_sph", "gayarabwild", "gaybbc", "gaybears", "gaybrosgonewild", "gaychastity", "gaychats", "gaycheaters", "gaychubs", "gaycock", "gaycocksuckers", "gayconfessions", "gaycouplesgonewild", "gaycruising", "gaycuckold", "gaycumsluts", "gaydaddiespics", "gaydaddy", "gaydaddyporn", "gaydadsandboys", "gayexhibitionist", "gayfisting", "gayfreeuse", "gayfurryporn", "gaygermany", "gaygifs", "gaygloryhole", "gaygonewilder", "gaygooncave", "gaygoonerguys", "gaygroupsex", "gayholdthemoan", "gayincest_stories", "gaykink", "gaylovemaking", "gaymencock", "gaymencum", "gaymenfuck", "gaymensuck", "gaymersgonewild", "gaynsfwfunny", "gayotters", "gaypainal", "gayporn", "gayporn_nsfw", "gaypornclub", "gayporndaily", "gaypornhunters", "gayraceplayy", "gayrateass", "gayrateme", "gayrimming", "gaysbareback", "gaysexconfessions", "gaysiansgonewild", "gaysmalldicks", "gaysnapchatimages", "gaysnapchatshare", "gaystoriesgonewild", "gayteenporn", "gaytwitter", "gayuklads", "gaywatersports", "gayyiff", "gayyoungoldporn", "gayzoom", "gbr4r", "geekboners", "geekybikini", "geekychan", "geekygirls", "gendertransformation", "genshinimpacthentai", "genshinimpactnsfw", "genshinlewds", "gentledungeon", "gentlefemdom", "genzgirlsnsfw", "genznude", "georgiaswingers", "georgiawifesharing", "germancelebs", "germansgonewild", "getcuck", "gettingbigger", "gettingherselfoff", "gettingshredded", "gftjcreampie", "gfur", "ghostnipples", "giaderza", "giannamichaels", "giantess", "gifsgonewild", "gilf", "gilfasses", "ginavalentina", "ginger", "gingerbeauties", "gingerdudes", "gingerslutss", "girlcock", "girlcockegirlgooning", "girlcum", "girlfriendporn", "girlfriendsnsfw", "girlfriendwife", "girlinferioritycaps", "girlmasturbations", "girls4fatguys", "girlsaregirls", "girlscontrolled", "girlscuddling", "girlsdoingnerdythings", "girlsdoingstuffnaked", "girlsfarting", "girlsfinishingthejob", "girlsgw", "girlsholdingdicks", "girlshumpinggirls", "girlshumpingthings", "girlsindiapers", "girlsinflarepants", "girlsinlacefishnets", "girlsinleggings", "girlsinlululemon", "girlsinrealuniforms", "girlsinyogapants", "girlskissing", "girlsloveeatingcum", "girlslovetopee", "girlslovingcum", "girlsmakingabuck", "girlsnude", "girlsoftoronto", "girlson", "girlsontop", "girlspoopandfart", "girlspublicflashing", "girlsrimguys", "girlsshapedlikemewtwo", "girlsshowering", "girlssuckingtits", "girlsthatfuck", "girlsthatlovesex", "girlswatchingporn", "girlswearingstrapons", "girlswhocheat", "girlswhofuckfans", "girlswhoridedick", "girlswhoswallowcum", "girlswithgirls", "girlswithglasses", "girlswithiphones", "girlswithneonhair", "girlzgonewildcloudz", "girthgods", "give_nudes", "glasgowslutsgw", "glassesandhotasses", "glassesntitties", "gloryhole", "gloryholecreampie", "gloryholelocations", "gloryholewhoresgw", "gloryholey", "glutegirls", "goblingirls", "godasshole", "godbody", "goddesses_2", "godlyblowjobs", "godlycreampies", "godlyvagina", "godplus", "godpussyv2", "gokkun", "golfgw", "gonecivil", "gonemild", "gonemildcd", "gonemildover30", "gonemildplus", "gonewild", "gonewild18", "gonewild30plus", "gonewild_uk", "gonewildaudible", "gonewildaudio", "gonewildaudiogay", "gonewildcanada", "gonewildcd", "gonewildeu", "gonewildgbuk", "gonewildgermangirls", "gonewildgermany18", "gonewildhairy", "gonewildmetal", "gonewildmilitary", "gonewildplus", "gonewildscrubs", "gonewildsmiles", "gonewildstories", "gonewildtrans", "gonewildtube", "gooddoggirls", "goodgirl", "goodnsfwmorning", "gooned", "goonedmeetup", "goonerutopia", "goonettehub", "goonforalice", "goonforass", "goonforboobs", "goonhead", "goonhub4u", "gooningasians", "gooninggalore", "gooninghentai", "gooningtrees", "goontowomen", "goonvids4u", "gotboobs", "gothblowjobs", "gothdommymommies", "gothfuckdolls", "gothgirlfashion", "gothgirlsgw", "gothpussy", "gothsluts", "gothslutsgw", "gothwbreedingkink", "gothwhoress", "grabdatass", "grabhertitties", "gracecfulton", "grailwhores", "grambaddies", "grannylovesanal", "grannyoldwomen", "greatview", "grindingnsfw", "grok_porn", "grool", "groolgw", "groolstrings", "grooltasting", "groupofnudemilfs", "groupsex_gw", "groupsexhentai", "groupsexnsfw", "groupsome", "grower", "gsspot", "gstringqueens", "gstrings", "gurgaon_hookup", "guro", "gushinggirls", "guysfrombehind", "gwasapphic", "gwaustralia", "gwblackgirls", "gwcouples", "gwcumsluts", "gwdownunder", "gwnerdy", "gwpublic", "gyattass", "gymgirls", "gymgirlsnsfw", "gympawg", "gymsluts", "haileyrose_", "hairbrushdildo", "hairy", "hairy_trimmed_pussy", "hairyarmpits", "hairyassgirls", "hairyassholegirls", "hairyasswomen", "hairybearmen", "hairycunts", "hairycurvy", "hairygonewild", "hairygothgirls", "hairyhentai", "hairylatinas", "hairymuffs", "hairypie", "hairypussy", "hairypussybehind", "hairypussygw", "hairyskinnygirls", "hairyupskirt", "hairywomenaresexy", "haleyreed", "handbra", "handinpanties", "handjob", "handjobs", "handsfree", "handsfreetrans", "hangers", "hangingboobsonly", "hangingtits", "hangingtummies", "happycuckold", "happyembarrassedgirls", "happyfacial", "happygirls", "hardcore", "hardcorehentaibondage", "hardcorensfw", "hardcoreswinging", "hardporngifs", "hardvideos", "haremgirls", "harleydean", "harleyquinn_rule34", "harrypotterporn", "hauloverbeach", "hawaiinsfw", "hazbinbrothel", "hazelmoorexxx", "hdlesbiangifs", "headcrazy", "healsluts", "healthyporn", "heatherharmon", "heavyanal", "heavyhangingmilftits", "heavyknockers", "hedoesthework", "hegre", "heissundnackt", "helgalovekaty", "helltakerhentai", "helluvabrothel", "helpinghand", "helplesshentai", "hentai", "hentai__videos", "hentai_animensfw", "hentai_exhibitionism", "hentai_gif", "hentai_interracial", "hentai_irl", "hentai_with_audio", "hentaianal", "hentaianaru", "hentaiandroleplayy", "hentaibeast", "hentaibodywriting", "hentaibondage", "hentaibreeding", "hentaibullying", "hentaibuttholes", "hentaicaptions", "hentaichastity", "hentaicnc", "hentaicumsluts", "hentaifemdom", "hentaiforcedorgasms", "hentaihucows", "hentaihumiliation", "hentaiigooning", "hentailimitless", "hentaimemes", "hentainetorare", "hentainmanga", "hentaipetgirls", "hentaireverserape2", "hentaischoolgirls", "hentaislutmarks", "hentaisource", "hentaitrade_n_feed", "hentaivtubergirls", "hercockhisass", "hermosasnfsw", "herpov", "hesquats", "heteroflexible", "hewearspanties", "hiddenstrapon", "highheels", "highheelsfetish", "highheelsgw", "highheelsnsfw", "highmileageholes", "highresnsfw", "highschooldxdr34", "hijabixxx", "hinatahyugansfw", "hipbones", "hipcleavage", "hiphopallstars", "hiphopgonewild", "hipnotic_bbw", "hippie_chicks", "historiashot", "hitomi_tanaka", "hoegram", "hofbooty", "holdingit", "holdmyfeedingtube", "holdthemoan", "holewreckers", "holly_peers", "hololewd", "homegrowntits", "homemadegayporn", "homemadensfw", "homemadeporntube", "homemadexxx", "homesex", "homewrecker010", "homewrecker101", "homewreckergirls", "homewreckergonewildd", "homewreckersluts", "homewreckersonlyfans", "honeygold", "honkaiimpactrule34", "honkaistarrail34", "honkaistarrailhentai", "hookeduphentai", "hookuphotshot", "horny", "hornyamateurgirls", "hornygirls_102", "hornygrandmas", "hornyjail", "hornymilfnextdoor", "hornymoms", "hornymomsnextdoor", "hornypanties", "hornypetiteteengirls", "hornytrans", "hornywivesnextdoor", "horrormovienudes", "horsecockcreampie", "horsecockfuta", "horsecocksmasterrace", "hospitalwhores", "hot_women_gifs", "hotandbothered", "hotasiantimemachine", "hotasses", "hotbabes4k", "hotblackchicks", "hotblondes_", "hotcambabes", "hotchickswithtattoos", "hotclub", "hotdommes", "hotfallingdevilz", "hotgilfs", "hotgirls", "hotgirlsandwives", "hotgirlswithtattoos", "hotguyswithtattoos", "hothornyasshole", "hotlatinaporn", "hotmoms", "hotmomsafterhours", "hotofficegirls", "hotpast", "hotpastcaptions", "hotstuffnsfw", "hottest_chavs", "hottestabs", "hottestchavgirls", "hottestfemaleathletes", "hottestnakedgirls", "hottubfun", "hotwetpussy", "hotwife", "hotwife2", "hotwife4bbc", "hotwifecaption", "hotwifecaptions", "hotwifechallenges", "hotwifecuckolds", "hotwifeindia", "hotwifelifestyle", "hotwifelovers", "hotwiferequests", "hotwifeswingers", "hotwifetextmessages", "hotwifeyph", "hotwivescuckold", "hotwivesofpa", "houseofbnwo", "houseplantwhores", "housewivess", "houstoneyeswideshut", "houstonnsfw", "houstonr4r", "houstonswingers", "htownnsfw", "htownslutz", "hubaderangpinay", "hucow", "hucowfarm", "hucowxxx", "huge_dick_tiny_chick", "huge_udders", "hugeareolas", "hugeassallday", "hugeasses", "hugebicock", "hugeboobs", "hugeboobsdeepthroats", "hugeboobshardcore", "hugeboobsnatural", "hugecockclub", "hugedickstinychicks", "hugedildos", "hugefutanari", "hugehips", "hugelabialove", "hugenaturals", "hugestrapon", "hugetitsndass", "humanfleshlight", "humiliatedegradekink", "humiliatedvempowered", "humiliationbdsm", "humiliationcaptions", "humongousaurustits", "humongouschests", "humpingpillow", "hungfemboys", "hungrybutts", "hungteenboys", "hungtwinkfun", "hungtwinks", "hurthappy", "husbandsharing", "hutaonsfw", "hyderabad_hookups", "hydroerotic", "hymenaltagsgw", "hyperspermia", "hypnoboobies", "hypnogonewild", "hypnohentai", "hypnohookup", "iamatease", "icanseeyournipples", "icespicegw", "icreamedmypanties", "igdamn", "ignore_my_pussy", "igotmypregnancyboobs", "igwthreesomes", "illinoisswingers", "ilovebigbutts", "ilovebimbowhores", "ilovebraces", "ilovehotcockbabes", "ilovepawgs", "imfeelingnaughtytoday", "imonlyfans", "impregnation", "impresssedbycum", "inbreedingfantasy", "incest_captions", "incestclub", "incestconfessions", "incestconnection", "incestcreampies", "incestflixxx", "incesthentailegal", "incestobsessed", "incestsexstories", "incestsnaps", "incestsutra", "incesttaboofamily", "indialesbian", "indian_desi_bdsm", "indian_exhibitionism", "indiana_swingers", "indianactresshub", "indianapolis_hotwives", "indianbabes", "indiancelebhotscenes", "indiancelebs", "indiancelebscenes", "indiancucksgw", "indiangirlai", "indiangoddess", "indianhornypeople", "indianhotwife", "indianhotwifejunction", "indianig_of", "indianinstabaddies", "indiannutt", "indianownedwomen", "indianporn", "indianroleplay", "indiansexporn", "indiansexting", "indiansgonewild", "indiansissies", "indiantiktokthots", "indiatalkssex", "indonesiangirlsonly", "influencernsfw_global", "innie", "inniepenetration", "inniepussygirls", "inniepussylips", "innies", "innocentlynaughty", "innocentnudes", "inpublic", "insanelyhairymen", "insertions", "insertions_nsfw", "insex", "insta_lust", "instaboldreels", "instagramhotties", "instant_loss", "interracial_erotica", "interracialbbcsluts", "interracialhardcore", "interracialwild", "invincible_pornnn", "irelandgonewild", "ishouldbuyaboat", "italianboners", "italianfap", "italynsfw", "ithurtsgirlstoo", "itsherasshole", "ittybittytittyco", "iwanttobeagirl", "iwanttobeher", "iwanttobeherhentai", "iwanttobeherhentai2", "iwanttofuckherhentai", "iwanttosuckcock", "izzygreen", "jackandjill", "jacking", "jackofftoplayboy", "jadastevens", "jadekush", "jaidenanimationr34", "janewilde", "janitorai_official", "japaneseasses", "japanesebreastsucking", "japanesefacials", "japanesehotties", "japanesekissing", "japaneseporn2", "jav", "javboratory", "javdreams", "javover30", "jaydenjaymes", "jazlynray", "jeans_ass_nsfw", "jellyboobsgifs", "jennalynnmeowri", "jennaortegalust", "jenniferwhite", "jerkbudshentai", "jerkinginstruction", "jerkmatetv", "jerkoffchat", "jerkoffoncam", "jerkofftoanime", "jerkofftoporn", "jessarhodes", "jessicanigri", "jessierogers", "jewelpussy", "jewelzblu", "jewishgirlsgonewild", "jia_lissa", "jigglefucked", "jigglybutts", "jilling", "jillingcumsluts", "jillingwhilewatching", "jizzedtothis", "jjk_hentai69", "jockstraps", "joi", "joip", "joivids", "jojo34", "jord627_", "josephinejackson", "joymii", "juicy_masturbation", "juicyasians", "juicyjade9", "juicymommy", "juicytitsgifs", "jujutsukaisen_hentai", "juliaann", "juliajav", "jumalattaretpro", "jumpytitsgifs", "just18", "justfriendshavingfun", "justfriendsthatfuck", "justhotwomen", "justmommy", "justsuckit", "justwaxed", "jynxmaze", "kagneylinnkarter", "kaguyahentai", "kahoshibuya", "kalinkafox", "kaliroses", "kannada_adult_mindset", "karleegrey", "karmansfw18", "karmarx", "katekuray", "katestone", "kateupton", "katrina_jade", "katyaclover", "kawaiiblackgals", "kaydenkross", "kayleygunner", "kazumixxx", "keepsuckingaftercum", "keishagrey", "kelsimonroe", "kendra_sunderland", "kendralust", "kendralustnew", "kendraspade", "kenzieanne", "kenziereeves", "kerala_couples", "keralagw", "ketamine", "keyholder", "keyholdercaptions", "keyholdergonewild", "kiannadior", "kiernanbrennanshipka", "kiksextingg", "kimkardashianpics", "kimmygranger", "kink", "kinkposts", "kinktown", "kinky_insertions", "kinkybiporn", "kinkyteachers", "kissandfuck", "kissandride", "kittycage", "kneesocks", "kneesupfeetdown", "knockoutboobs", "knot", "knotty", "knottyworship", "kochinsfw", "kolkata_wifeswap", "komilewd", "konosubansfw", "koreanactressfap", "koreancelebrityfap", "koreanhottiesreal", "koreannsfw", "koreanpornmovie", "kpopfap", "kpophotties", "krissylynn", "kristyblack", "kuroihada", "kurwasuka", "kyliejennerpics", "kyliepage", "labeautefeminine", "labiadangling", "labiadarkmeat", "labiagw", "lactating", "lactatingmoms", "lactation", "lactationfixation", "lactationgw", "lactationporn", "lactationstation", "lacylennon", "ladiesinleather", "ladiesofcosplay", "ladiesofdisneychannel", "ladiesofthemcu", "ladiesofwrestling", "ladybonersgw", "ladyboy_porn", "ladyboyporn", "ladyboys", "lanarhoades", "landingstripnsfw", "lapdance", "laracroftnsfw", "largelabiaconnoisseur", "largemilkers", "largenaturaltits", "larkinlovexxx", "lasirena", "lasirena69", "latexcosplay", "latexfetish", "latina_bbw", "latinaadmirer", "latinabbw", "latinacuties", "latinalustland", "latinamilfs", "latinaonlyfans", "latinas", "latinas_amatuer_only", "latinasbj", "latinasgw", "latinasruledaworld", "latinateensgonewild", "latinathicc", "latinawifeys", "latinchickswhitedicks", "latinhotclub", "lauraearnesty", "laurenphillips", "laurine_busty_model", "laylajenner", "laylalondon", "leagueoflegendsnsfw", "leahgotti", "leaks", "leannecrow", "learningfromothers", "legalcollegegirls", "legalteens", "legalteensgw", "legalteentits", "leggings", "leggings_gone_wild", "leggings_haven", "leggings_pussy_bulge", "legs", "legs_up", "legsandheels", "legssfw", "legsuppantsdown", "lemmeseeyourbulge", "lena_the_plug", "lenapaul", "lesbian_foot_worship", "lesbian_gifs", "lesbiandrip", "lesbiangirlsporn", "lesbiangonewild", "lesbianoral", "lesbians", "lesbiansloppykisses", "lesbianspitkissing", "lesbianstraponfucking", "lesdom", "letboysbemanipulated", "letsnotmeet", "letsseethemboobs", "letsseeyourboobsinbra", "lewd", "lewd_not_hentai", "lewdgames", "lewdnation", "lexilore", "lexiluna", "lickablestarfish", "lickityslit", "lightskin", "lightskinbeauties", "lilystarfire", "limitlessrp", "limpclittysissy", "lingerie", "lingerieforsex", "lingeriegw", "lingeriemilfs", "lingerienoir", "lingerieplus", "lingeriewomen", "lionessintherain", "lipsforreddit", "lipsthatgrip", "lipsthatgripamateur", "lisaann", "lissyelizondo_", "literotica", "littlecaprice", "littlespace", "littlewaistbigass", "livysworld", "liyasilver", "lizbethrodriguez1", "lizkatz", "lonestarallstars", "long_porn", "longlabiagw", "longnipples", "longpussylips_", "longsaggytits", "longthicknipples", "longtonguefetish", "loona_nsfw", "loosepussyland", "losangelespersonals", "losangelesswingers", "lostbetsvids", "love4ass", "love_my_bush", "loveanal", "lovebbws", "lovense", "lovethylabia", "lowhangers", "loyalgirls", "luciewilde", "luckycameraman", "luckypierre", "lucyli", "luluchu", "lululemonleggingz", "lunastar", "lustery", "lustforsex", "luxurygirl", "lxtinawrld", "macromastiacam", "macromastiairl", "macromastiaqueens", "madison_ivy", "madisonbeerlewd", "magichentai", "magicmouth", "maidhentai", "maidsex", "makemefeelgood", "makemesuffer", "makensfwgreatagain", "makimahentai", "makingoff", "malayali_gonewild", "male_superiority", "malearmpits", "malecumfetish", "maledomempire", "malenamorgan", "malepubes", "malesmasturbating", "maleunderwear", "malluhot", "mallupornaddictz", "malmalloy", "manass", "mandymuse", "mangalsutra_n_boobs", "mansex", "manyvids", "maria_nagai", "mariaryabushkina", "marinkitagawar34", "mariorule34", "marriedandtakencock", "marriedbicuriousmen", "marriedbidownlow", "marriedbutchatting", "marvelnsfw", "marvelrivals_nsfw", "marvelrivalsr34nsfw", "masculinemalechastity", "maseratixxx", "massachusettsgonewild", "massagesexporn", "massivecock", "massivefacial_epiccum", "massiver_shemale_hahn", "massivetits", "massivetitsnass", "masteruwuoficial", "masturbating4u", "masturbatingcasually", "masturbatingqueens", "masturbation", "masturbationgonewild", "masturbationhentai", "matingpressxxx", "maturehotwomen", "maturemilf", "maturemompics", "mdma", "mdmamollygonewild", "mean_captions", "measuringup", "meatcrayon", "meatyvaginas", "mechanicalsluts", "medical", "medicalgore", "meganrain", "melaninbuttholes", "melaninvixens", "melbournegirls", "melodymarks", "mencummingnsfw", "mengw", "menintroublejav", "menshighjinx", "menshowering", "menshowingoffnaked", "mensundies", "menwithtoys", "metalgirls", "metart", "meth", "mexicana", "mexicanagirls", "mexicanasdesnudas", "mexicancock", "mexicancocks", "mexicoswinger", "mfm_lifestyle", "mfmsizecomparison", "mharpandhentai", "miakhalifa", "miakhalifax", "miamalkova", "michigangw2", "michigannaughtypeople", "michiganpussy", "michigansecrets", "michiganswingers", "michigantitties", "microsissyclitty", "midget_club", "midgetsdoingporn", "midgetxxxx", "midriff", "midsizewomen", "midwest_freaks", "midwest_hotwives", "mikasahentai", "mikeadriano", "mikomihokina", "mila_azul", "milenavelba", "milf", "milf2gilf", "milf2gilflove", "milfasses", "milfblast", "milfbody", "milfbootys", "milfcumsluts", "milfhunter69", "milfie", "milfpawg", "milfpornx", "milfs", "milfs_are_wild", "milfs_fucking", "milfs_gw", "milfsandgirls", "milfsbooty", "milfxxxof", "militarygonewild", "militarymen", "milkingdairyfarm", "milkingtableporn", "milkymilfs", "millennials_gone_wild", "milliebobbybrown2", "milliebobbybrownhq", "milliebobbybrownpics", "mindbreak", "miniskirt", "minus8", "mirrorblows", "mirrorselfie", "miso_paradise", "misogynisticlife", "misogynygonewild", "misogynykinkmemes", "missionary", "missionaryfucking", "missionarygirls", "missionaryhentai", "missionaryonly", "missionarysoles", "mistress", "mistresszone", "mistynsfw", "mitsurihentai", "mixedracegirls", "mixedracegirls_nsfw", "mmababes", "mmf_bisex", "mmf_ffm_threesome", "mmgirls", "mngonewild", "moaning_fetish", "models", "mollylittleporn", "mom_bod", "momblackedcaptions", "mombod", "mombodnextdoor", "mombody_", "momcestgold", "momcuckoldsson", "mommy_captions", "mommy_tits", "mommycock", "mommydom", "mommyheaven", "mommymaterial", "mommymilfs", "mommytittiesandtummy", "momnsfw", "momntr", "mompov", "moms_gone_wild", "moms_in_thongs", "momsbangteens", "momsgonemild", "momsgonewild", "momsmilfsmaturesgilfs", "momsonincest", "momsonpov", "monansfw", "monstercocks", "monsterdicks", "monsterfucker", "monstergirl", "monstergirlsirl", "monstermen", "monstermusume", "monsternipples", "monstertits", "mooning", "morbidreality", "moresexyasmrgirls", "morgpie", "moriahmillsof", "mormon_nsfw", "motherdaughterincest", "moundofvenus", "mouthwateringpussy", "mouthwideopen", "moviestyleporn", "mrspoindexter", "mtf_ftm_nsfw", "mtfbeautyandfashion", "mtfselfies", "muchihentai", "mumbai_gw", "mumbaigw", "mumbaigwild", "musclebarbies", "musclegirlart", "musclegirlof", "musclegirlsflexing", "muscleworship", "mushokutenseihentai", "musk4musk", "my_celebrity_crush", "my_sissycaptions", "myaigf", "mycherrycrush", "mycleavage", "mydressupdarlingnsfw", "myheroacademiahentai", "myheroacademiahentai2", "myhotteenbody", "mylf_", "mysogynyfarm", "mywifespanties", "mywifespussy", "nadyanabakova", "nagatorohentai", "nagihikaru", "nailfetish", "naked", "nakedactress", "nakedadventures", "nakedbutnotafraid", "nakedcountrygirls", "nakedgirlexposed", "nakedindiangirl", "nakedinthekitchen", "nakedonstage", "nakedtwerking", "nakeduk", "nakedyoga", "nakedyogawomen", "nancy_a", "naomiwoods", "narcissisticabuse", "naruto_hentai", "nashvillegw", "nastyebonytreats", "nastyhentai", "natalee", "natashanice", "nativeamericanbabes", "naturalbabes", "naturalboobs", "naturalboobspornstars", "naturalcurves", "naturalgirls", "naturalmilf", "naturalpenis", "naturaltitties", "naturenudes", "naughtiestsweeties", "naughty_mexican_wife", "naughty_nurses_nsfw", "naughtychicks", "naughtyconfessions", "naughtyfromneglect", "naughtygamergirls", "naughtygrandma", "naughtyhornywives", "naughtyinpublic", "naughtypassengers", "naughtypiss", "naughtyrealgirls", "naughtywives", "navelnsfw", "navimumbaigw", "ncgw", "ncwives", "neatbush", "necktacular", "nederlandsegeilheid", "needyass", "needyboobs", "needynudes", "needypussy", "needysluts", "neighborhoodmilf", "nekane", "nekohentai", "nekoirl", "nekomimi", "nerdy_hardbodies", "nerdygonewild", "netorare", "newanimecumtributes", "newbnwo", "newmoderncouples", "newyorknine", "newyorkninemild", "newyorkninewild", "newzealandgirls", "newzealandonlyfans", "nextdoorasians", "nezukolewds", "nhentai", "nicoleaniston", "nicoledoshi", "nicolettesheanew", "nikkemobile", "nikkensfw", "nikkibenz", "nintendowaifus", "nippleclamp", "nipplepiercing", "nipples", "nipplesbeforeandafter", "nipplesuction", "nipslips_nsfw", "nipsunderclothing", "nj4nj", "nlcelebs", "nobra", "nofans", "nofansallowed", "nofanscouples", "nohoesjusttoes", "nomakeupallowed", "nomakeupxxx", "non_nudegooned", "nonbinarynsfw", "nonchalant_pee", "nopanties", "nopullingout", "nordgw", "normalizenaked", "normalnudes", "normalnudesgonewild", "northcarolinaswingers", "norwaygonewild", "nostalgia_panties", "nostalgiafapping", "not_incest", "notadildo", "notgayatall", "nothingunder", "notnormalporn", "notsafefornature", "notvanilla", "nsfl__", "nsfw", "nsfw2", "nsfw411", "nsfw_amateurs", "nsfw_anything_goes", "nsfw_china", "nsfw_cruise", "nsfw_fuck_suck", "nsfw_fuckdolls", "nsfw_gif", "nsfw_gifs", "nsfw_hardbodies", "nsfw_html5", "nsfw_japan", "nsfw_lingerie", "nsfw_outdoors", "nsfw_plowcam", "nsfw_polska", "nsfw_pregnant", "nsfw_redhead", "nsfw_roleplay", "nsfw_snapchat", "nsfw_unexpected", "nsfw_zhentai", "nsfwaccumulator", "nsfwanimegifs", "nsfwart", "nsfwartifact", "nsfwasianbeauties", "nsfwasmr", "nsfwbigtities", "nsfwbraids", "nsfwcelebs", "nsfwcosplay", "nsfwcostumes", "nsfwcouplesporn", "nsfwcyoa", "nsfwfashion", "nsfwgaming", "nsfwgenerators", "nsfwgenuniebeauties", "nsfwgif", "nsfwgifsmonster", "nsfwhardcore", "nsfwhardfuck", "nsfwiama", "nsfwkarmawhores", "nsfwmemes", "nsfwnextdoorgirls", "nsfwoutfits", "nsfwpee", "nsfwskyrim", "nsfwtalking", "nsfwteenbeauties", "nsfwverifiedamateurs", "ntr", "nuclearrevenge", "nude", "nude_preggos", "nude_selfie", "nudebeach", "nudebeach_freaks", "nudecelebsonly", "nudecosplay", "nudecutegirls", "nudegermangirls", "nudegermans", "nudegirlshub", "nudehiking", "nudenonnude", "nudenurses", "nudepicshub", "nudes", "nudes_heaven", "nudetwerk", "nudist_beach", "nudist_exhibitionist", "nudists", "nunhentai", "nunsploitation", "nvg_nsfw", "nylonfeetlove", "nylonsgonewild", "nylonsnsfw", "nylonsoles", "nympho", "nymphohentai", "nyr4r", "nzgirlsgw", "nzgonewild", "obsessedwithcelebs", "obsf", "octavia_red", "oculusnsfw", "officelady", "officemilf", "officialjadeteen", "offlinetvgirls", "offseasonthickness2", "ofgirlsselfies", "ofgirlsteens", "ohiocuckoldpersonals", "ohiohookups", "ohior4r", "oiledass", "oiledporn", "oilporn", "oklahomafuntimes", "old_ladies", "oldandyounglesbians", "olddicks", "oldenporn", "older_moms", "olderbimen", "oldschoolcelebs", "oldschoolcoolnsfw", "oldschoolhot", "oldyoungtabooporn", "oliviadunne", "oliviarodrigonsfw", "omgbeckylookathiscock", "omnomnomtits", "onechick2dicks", "onedickmanychicks", "oneminuteporn", "onepiecehentaiz", "onepiecesuits", "onepiecevixens", "onherback", "onlineaffairs", "onlinesugar", "onlyamateurporn", "onlybutzz", "onlybwc", "onlycurvygw", "onlyeliteasses", "onlyfaces", "onlyfans", "onlyfans101", "onlyfans101asstastic", "onlyfans101brandnew", "onlyfans101bustybabes", "onlyfans101fitgirls", "onlyfans101hotmombods", "onlyfans101inked", "onlyfans_blessed", "onlyfans_gone_asian", "onlyfans_moms", "onlyfans_phatasses", "onlyfans_teen", "onlyfans_wild", "onlyfansaddict", "onlyfansasstastic", "onlyfansbestever", "onlyfansblonde", "onlyfansbrunette", "onlyfansbusty", "onlyfansbyindians_", "onlyfanschicks", "onlyfanschubbybbw", "onlyfanscollabs", "onlyfanscolombia69", "onlyfanscouplesonly", "onlyfanseroticgirls", "onlyfansfaces", "onlyfansfootlovers", "onlyfansgirls", "onlyfansgirls102", "onlyfanshairy", "onlyfanshottest", "onlyfansjustright", "onlyfanslynsfw", "onlyfansmilf", "onlyfansnaturallyhot", "onlyfanspetite", "onlyfanspromo", "onlyfanspromotion", "onlyfansreds", "onlyfansreviews", "onlyfansshmilfs", "onlyfanssmallgirls", "onlyfanstransgirls", "onlyifshespackin", "onlynatural", "onlynaturalboobs", "onlynudechicks", "onlypornnsfw", "onlyshavedgirls", "onlythicc", "onmww", "onoff", "onoffcollages", "ontariogonewild", "oopsthatsdeadly", "openshirt", "opiates", "oppai_gif", "oppaihentai", "oppailove", "oralhentai", "orgasmcontrol", "orgasmgirls", "orgasmiccontractions", "orgasms", "orgasmtorture", "orgyandgroupsex", "orgysexporn", "orslokx", "outdoorbondage", "outdoorrecreation", "outdoorwhores", "outercourse", "outercourseplus", "ovalnipples", "overlordnsfw", "overwatch_porn", "oyakodonhentai", "paag", "packofilia", "page3glamour", "painal", "painbdsm", "paizuri", "pajamabutts", "pakisgonewild", "pale_girls", "palebeauties", "palegirls", "palg", "palgss", "panties", "pantiesfuckvideos", "pantiesinhermouth", "pantiesreveal", "pantiesunderjeans", "pantsu", "panty_lines", "pantyhose_nopanties", "pantyobsession", "pantypeel", "paraisohentai", "partygirlsgw", "partysexporn", "passionx", "pastthepop", "paswingers", "patatinavipforum", "pawg", "pawg_bbw_booty", "pawgbehavior", "pawgbooties", "pawgie", "pawglove", "pawgpassion", "pawgriding", "pawgtastic", "paytonpreslee", "peachfuzz", "peachjars", "peds", "pee", "peeandsquirtgifs", "peegonewild", "peekink", "pegging", "pegging_only", "pegging_unkinked", "peggingandfemdom", "peggingcaptions", "peggingfun", "pegginghentai", "penetration_gifs", "penis", "penissleeve", "peptides", "perfectbody", "perfectdick", "perfectpussy", "perfecttits", "perfecttitsandpussy", "perfexxxion", "perky", "perkybutts", "perkychubby", "permanentbondagebdsm", "perv_mom", "pervgirlsgonewild", "peta_jensen", "petajensen", "petgirls", "petite", "petite_18", "petite_women", "petiteandtiny", "petiteboobbounce", "petitegonewild", "petitejav", "petiteteensgonewild", "petitetits", "petitexs", "petplay", "petplaybdsm", "pets_and_ownwers", "phatassamateur", "phatassblackgirlz", "phatassfemboys", "phatassvideo", "phatasswhitegirl", "phatasswhitegirls", "phatcoochie", "phatpussy", "phgonewild", "phgonewildcurvy", "phgwcouples", "phoenixmarie", "phonesex", "phr4r_ncrplus", "piercednipples", "piercednsfw", "piercedpleasure", "piercingnsfw", "piercingsbdsm", "pigtails", "pillowhumping", "pillowtalkaudio", "pinayhottiesgonewild", "pinaytiktok2", "pink", "pinkchocolate", "pinkishpussy", "pinoycouplesgonewild", "pinup", "pinupgirls", "piperperrilove", "pipetobacco", "piss", "pissdrinkingsluts", "pissing", "pissingpeeingporn", "pixelartnsfw", "pizzadare", "plastt", "plasttpros", "plasttv2", "playboy", "playboy_gifs", "playitfortheplot", "plowcam_nsfw", "plumper", "plussizedhotwives2", "plussizepantylovers", "pmclub", "pnpplayground", "pnw_4_adults", "poa_riding", "pocketsizedsluts", "pokemon_r34", "pokemonnsfw_", "pokeporn", "pokesluts", "pokies", "politicsplay", "poly_asian_girls", "ponytails", "porn", "porn2020", "porn24_7", "porn_addictz", "porn_gifs", "porn_incest", "porn_sound_phone", "porn_with_sounds", "porn_withsound", "pornattack", "pornbloopers", "porncomics", "porncum", "porndaily777", "pornforbarbarians", "porngallery", "pornhailstorm", "pornheat", "pornhub", "pornhubads", "pornhwa", "pornid", "porninfifteenseconds", "pornischeating", "pornism", "pornjuice", "porno_zone", "pornobehindthescenes", "pornolegends", "pornomemes", "pornrelapsed", "pornst4rs", "pornstar_domain", "pornstarhq", "pornstarlethq", "pornstars", "pornstars_gw", "pornstarsonpoles", "pornstarvspornstar", "pornvidpicgif", "pornwha", "pornwhoreexpressions", "pornworld__", "portalpanties", "postorgasms", "poundedpussy", "pov_cowgirl", "povpornvids", "povride", "povsuck", "povtranny", "pptts", "precum", "predicamentbondage", "predicamenthentai", "preggogonebad", "preggohentai", "preggoporn", "pregnantdream", "pregnantgonewild", "pregnantonlyfans", "pregnantpetite", "pregnantporn", "pregnantporn_nsfw", "pregnantpussies", "pregnanttitsgw", "prematurefetish", "premiumcheeks", "presscumference", "prettyaltgirls", "prettychickluvbigdick", "prettyfacesnsfw", "prettygirls", "prettyladiesnsfw", "prettylittlecumsluts", "pretzelposition", "pristinegirls", "priyarai", "progressivegrowth2", "prolapsedsluts", "prolapseville", "promoteonlyfans", "pronebone", "pronepawgs", "propertyofbbc", "prostatemassage", "prostateplay", "prostatepleasure", "psychedelics", "public", "public_gw", "publicbeachnsfw", "publicblowjobs", "publicboys", "publicdare", "publicdisplay", "publicfeetpics", "publicflashing", "publicfucktube", "publichalloffame", "publichentai", "publicnudity", "publicplaying", "publicplug", "publicreminders", "publicsex", "publicsexhub", "publicsexporn", "publicshowoff", "publicslutwear", "publictease", "publictgirls", "puffies", "puffynipples", "pukedeepthroating", "pulsatingcreampies", "pulsatingfetish", "pumping", "pune_fwb_", "punegw", "punegwild", "puneslutsgw", "punjabicouples69", "punkgirls", "punksluts", "puppygirlpetsmart", "puppygirls", "purefemboy", "pushherhead", "pushing", "pushingoutplugs", "pussiescloseup", "pussy", "pussy2000s", "pussy_closeup_only", "pussy_from_behind", "pussy_nectar", "pussy_perfection", "pussy_selfies", "pussy_shrine", "pussy_vagina_lover", "pussyaddicts", "pussydestruction", "pussyflashing", "pussyfree_whiteboy", "pussyfreeporn", "pussygape", "pussygripping", "pussyisperfect", "pussylemonade", "pussylevel10", "pussylipsgrip", "pussymound", "pussypassdenied", "pussyperfectionx", "pussypicrequest", "pussypumpslut", "pussyrating", "pussyspreaders", "pussysquirting", "pussystretching", "pussytitsfrombelow", "pussytorture", "pussywagonnsfw", "pussywallet", "putaria", "pwetgonewild", "qos", "qoslut", "queenofspades", "queensofanal", "quick_hentai", "quintupletshentai", "quiver", "r4rindia", "r4rsydneyxxx", "r4rtoronto", "raceplay", "raceplay_hot", "rachelstarrnew", "raelilblack", "raidennsfw", "random_acts_of_boobs", "random_acts_of_pizza", "random_acts_of_sex", "randomactsofblowjob", "randomactsofmuffdive", "randomsexygifs", "rape_hentai", "rapunzel", "rarebbw", "rate", "rate_my_areolas", "rate_my_ass", "rate_my_feet", "rate_my_nipples", "rate_my_tits", "rate_my_wife_", "ratemyass", "ratemyass_", "ratemyassnsfw", "ratemyboobs", "ratemybootyplease", "ratemycock", "ratemynudebody", "ratemypussy", "ratemyrack", "ratemytitsoutoften", "ratethatass", "ratethatbody", "ravenhaired", "ravennsfw", "ravensfw", "reaganfoxx", "real_sexy_milfs", "real_wives_of_reddit", "realahegao", "realamateurfucking", "realamateursgonewild", "realbbwwivesonly", "realcouplesporn", "realfucking", "realgirls", "realgirlscameltoe", "realgirlslovesex", "realgymbunnies", "realhomemade", "realhomeporn", "realinceststories", "realisticaiporn", "realitydick", "realitydicks", "realjilling", "realmilf", "realmoms", "realmomsgonewild", "realonlyfansreviews", "realpee", "realpublicnudity", "realpussyeating", "realscatgirls", "realsexporn", "realsexyselfies", "rearcock", "rearpussy", "recoil_tiktok", "redditnsfw", "redditorcum", "redgifs", "redgifs3some", "redgifsamateur", "redgifsanal", "redgifslesbian", "redgifsoral", "redgifssolo", "redgifstrans", "redgifsvertical", "redheadbeauties", "redheadedgoddesses", "redheadgifs", "redheadmilfs", "redheads", "redheadsporn", "redlingerie", "refreshingporn", "relatos_y_confesiones", "religionporn", "remylacroix", "residentevil34", "resonantfrequency", "retropornstars", "retroussetits", "revealing_nsfw", "reversegangbangz", "rezerohentai", "riaesuicide", "ribcage", "rice_cakes", "richelleryan", "riding_bitches", "riding_cock", "riding_queens", "ridingcowgirlxxx", "ridingxxx", "rileyreid", "rimjob", "rimming_nsfw", "rippedlowergarments", "ripplingass", "riskyporn", "risquephoto", "roadheadgirls", "robloxr34", "roleplay__hentai", "roleplaydiscord", "roleplayheaven", "roleplayhentai_dark", "romirain", "ropebondage", "ropes", "rosemonroe", "roughanal", "roughedupcuties", "roughlesbiansex", "roughporn", "roughscenes", "roughsex", "royaltreatment", "rteengirls", "rubbingcockonherface", "rubbingherpussy", "rugsonly", "ruinedorgasms", "rule34", "rule34_omniverse", "rule34aiart", "rule34disney", "rule34feet", "rule34gay", "rule34lol", "rule34residentevil", "rule_34", "russianbabes", "sabrina_nichole", "sabrinacarpenterlewd", "sacramentogonewild", "safe4trans", "safesexph", "saggy", "saggytiddies", "saggytit", "sakuraharunonude", "samantha_saint", "sanantonioswingers", "saohentai", "sapphicsexualityplay", "sarah_xxx", "saraharabic", "sarahvandella", "sarajay", "sareebeauties", "sashagrey", "satinpanties", "satxgonewild", "saucesharingcommunity", "saunagw", "savannahbond", "saynotodesibois", "saynotowhiteboys", "saynotowhitegirlss", "scalieporn", "scatporn2", "scenegirls", "schoolgirljav", "schoolgirlminiskirts", "schoolgirlsgonewild", "schoolgirlskirts", "schoolgirlsluts", "schoolgirlsxxx", "scissoring", "scissoringporn", "scotlandsexchat", "scrubsgonewild", "sdnsfw", "seattlegw", "secretary", "secretshideawayresort", "seduction", "seethru", "selectedteens", "selenagomezlust", "selffuck", "selfie_heaven", "selfietits", "selfsquirting", "selfsuck", "selfworship", "sellingonline", "seltinsweetie", "seltinsweetyofficial", "sensual_photography", "sensualartwork", "sensualasmrhaven", "sensualcockworship", "sensualcurves", "sensualfemdom", "sensualjane", "sensualmfm", "sensualmmf", "sex_comics", "sex_feet_kinks_fetish", "sexbrunette", "sexdolling", "sexdolls", "sexfantasies", "sexiestmilfs", "sexiestpetites", "sexinfrontofothers2", "sexinrealpublic", "sexmemes", "sexondrugs", "sexonmolly", "sexover30", "sexpositionsnsfw", "sexpositive", "sexselling", "sexsells", "sexstories", "sexstoriesgonewild", "sextingandroleplayy", "sextingrush", "sextnosell", "sextoons_club", "sextoys", "sextoyscollection", "sextoysgw", "sextoysinuse", "sextreffen_und_mehr", "sextrophies", "sextstories", "sextwithmenow", "sexualidade", "sexwithbigtits", "sexworkers", "sexy", "sexy_angels", "sexyasianpeople", "sexyassbootybutt", "sexyblackfemale", "sexybutnotnude", "sexybutnotporn", "sexybutporn", "sexychicksinpics", "sexyflightattendants_", "sexyfrex", "sexygirls", "sexygirlsinboots", "sexygirlsinjeans", "sexyhair", "sexykorean", "sexylooking", "sexymusicians", "sexynormalgirl", "sexyover50", "sexypineapples", "sexypolishyoutuber", "sexyselfie", "sexystories", "sexytummies", "sexywomanoftheday", "sfmcompileclub", "sfwcleavage", "sfwnextdoorgirls", "sfwredheads", "sggonewild", "sgslutsclub", "shadman", "shaftshining", "shaidenrogue_", "shakingboobs", "shareingsexywife", "sharesnapchat", "shareyouramaturewife", "sharonlee", "shaveddicks", "shavedpussies", "shebooty", "shebussy", "shedoesthework", "sheergirls", "shefem", "shefuckshim", "sheisbigger", "shelikesitrough", "shemale_big_cock", "shemale_in_public", "shemaleaccidentalcum", "shemaleaddict", "shemaleaddiction", "shemalecumfromhandjob", "shemalecumhandsfree", "shemalecumwhilefucked", "shemaledongs", "shemalefuckingmale", "shemalegonewilder", "shemalehandjobcum", "shemalenaked", "shemales", "shemales_porn", "shemalesatisfactions", "shemalesbareback", "shemalescock", "shemaleselffacials", "shemalesfuck", "shemaleslut", "shemalesnew", "shemalesparadise", "shemalespornvideos", "shemalesuckcock", "shemalethirst", "shemaleutopia", "shemalewank", "sheneedscum", "sheobeys", "shepostsherself", "sheridesit", "sheseducedme", "shesgonnacum", "shesuckshim", "shetakestheknot", "shethetruth", "shibari", "shinmegamihentai", "shinobuhentai", "shinybondage", "shinyleggings", "shinyporn", "shionutsunomiya", "shioritsukada", "short_hentai", "short_porn", "shortandslender", "shorthairchicks", "shorthairedhotties", "shortstacks", "show_off_dick", "showerbeer", "showerbeergonewild", "showergirls", "showerorange", "showeverythingnswf", "showingasshole", "showingoffwifey", "showmeyourholebro", "showmeyourmilf", "shroomsq_", "sideboob", "sidegirlies", "sidelips", "sidestripeshorts", "sidewinders", "simps", "siripornstar", "sisbroincest", "sissies", "sissiesbeingused", "sissiesinaction", "sissificationacademy", "sissificationproject", "sissy", "sissy_bbc_dreams", "sissy_caption", "sissy_captions", "sissy_harem", "sissy_humiliation", "sissy_porn", "sissycaptionpalace", "sissycaptions", "sissycaptionstories", "sissychastity", "sissycrush", "sissydadss", "sissydressing", "sissyfemdom", "sissyforpleasure", "sissygasm", "sissygermany", "sissygifs", "sissyguide", "sissyheaven", "sissyhentai", "sissyhentai2", "sissyhentaibdsm", "sissyhentaicaptions", "sissyhentaicomics", "sissyhumiliation", "sissyhypno", "sissyhypnovideo", "sissyinspiration", "sissykik2", "sissylink", "sissyology", "sissypegging", "sissypersonals", "sissyplace", "sissyrewired", "sissytrainer", "sissyuk", "sissywhitebois4bnwo", "siswimsuitgirls", "sitonyourface", "sizediffrence", "sizequeenhaven", "skinnybabes", "skinnydipping", "skinnydudes", "skinnyfaketits", "skinnystarlets", "skinnywhitegirls", "skinnywithabs", "skinout", "skirt", "skirtdressporn", "skirtsgw", "skybri_xxx", "skylanovea", "skylarvox", "slapsandbeats", "slave_humiliation", "slaveauctions", "slightcellulite", "slightlychubby", "slimegirls", "slimthicc", "slimthick", "slingbikini", "sloppyseconds", "slut", "slut_milfs", "slutbros", "slutmuscle", "slutoon", "sluts", "slutsandcumdumps", "slutslastrefuge", "slutsofonlyfans", "slutsofsnapchat", "slutty", "sluttyaf", "sluttyconfessions", "sluttydreams", "sluttydresses", "slutwife", "slutwife_sharing", "slutzys", "smallasian", "smallasians", "smallboobs", "smallbreastsarebest", "smallcutie", "smalldickfitbody", "smalldickgirls", "smalldickhumiliation", "smalldickporn", "smalldickpositivity", "smallgirlslover", "smallpenishumiliation", "smalltitsarebest", "smalltitsbigass", "smalltitsbiglips", "smilers", "smileygirls", "smokingfetish", "smoltiddygothgf", "snakebutt", "snapchat_gone_wild", "snapchatbuds", "snapchatgonewild", "snapchatsextingtrade", "snapgaysexting", "sneakypeeks", "sniffherdirtyass", "snowbunnys", "snowbunnysnsfw", "snowwhites", "soakedhentai", "soaking_panties", "socalgonewild", "socallatina", "socalr4r", "socalswingers", "soccermomsgw", "sockfetish", "socksgonewild", "softcore", "softcorenights", "softcoresweeties", "softies", "softmaledom", "softsuck", "sogoodtobebad", "sohotithurts", "solazola", "soles", "solesandface", "soleslovers", "solo_girls", "solomasturbation", "solomasturbationwoc", "someofyoumaydie", "sommerray", "sonicporn", "sophiedee", "sounding", "sourcefound", "sources4porn", "sourcewithlinks", "southeastasiansgw", "southfacingnipples", "southfloridasluts", "spanking", "spanking_punishments", "sph", "spicy99", "spicyfemboys", "spidergwen_34", "spitfetish", "spitroastedgw", "splitvidpicgifcomps", "splitview", "spongeboobsgifs", "sportsbrasgw", "sportshentai", "spreadeagle", "spreadem", "spreadhairypussy", "spreading", "spreadinghentai", "spreadopenpussies", "spreadpussybigsmiles", "springbreaksluts", "spyxfamilyhentai", "squatfuckxxx", "squattinggirls", "squirtersgonnasquirt", "squirtgirls", "squirting", "squirting_gifs", "squirtingfetish", "squirtingporn", "squirtingvideos", "squirtle_squad", "squirtwhilefucked", "ssbbw", "ssbbw_400lb_plus", "ssbbw_fans", "ssbbwadmirers", "ssbbwpears", "ssunbiki", "stacked", "stackedbabes", "stackednsfw", "stacycruz", "stagvixenlife", "stagvixenlife_r4r", "standingasshole", "standingbuttpose", "standingdoggyposition", "standingnudewomen", "standingout", "standit", "starfirensfw", "starwarsnsfw", "staryuukisincensura", "stealthvibes", "stellacox", "step_fantasy_gifs", "stepfantasyproduction", "stephaniemichelle", "stepmompornfantacy", "steppornspot", "stepsisters_porn", "steroidclit", "steroids", "stevenuniversensfw", "stillstraightcaptions", "stims", "stinkystarfish", "stlouisgw", "stockings", "stockingsandhighheels", "stockingsgw", "stockingsworld", "straightgirlsplaying", "straightpegging", "straighttogay", "straighttosissy", "straightturnedgay", "strapon", "strapon_lesbians", "strapondivas", "straponpov", "streamgirls", "streetfighter_r34", "stretchedtothelimit", "stretchmarks", "stretchmarkstits", "stripchatofficial", "stripgirls", "stripper", "strippers", "stuckhentai", "stuckporn", "stuffers", "stupidpornfaces", "stupidslutsclub", "submissive", "submissiveasiansluts", "submissivegoodboys", "submissivemalehentai", "submissiveteengirls", "subsanctuary", "succubus", "suckers", "suckher", "suckingherownnipples", "suckingontits", "suctionblowjobs", "suctiondildos", "sugarbabysluts", "sugardatingforum", "sugarlifestyleforum", "suicidegirls", "suicidegirlsassholes", "summertimesaga", "sundresses", "sunnyleone", "supercutebabesjizzed", "supercutsnsfw", "superduperass", "superheroporn", "superherosluts", "supermodelindia", "supersizedebonylovers", "surpriseanal", "swallowmyspit", "sweatygirls", "sweetiefoxclub", "swensfw", "swimmerporn", "swimsuithentai", "swimsuitsex", "swimsuitsuccubus", "swingercouplesgw", "swingerphilippines", "swingers", "swingers_foursome", "swingersbullmarket", "swingersgermany", "swingersgonewild", "swingersgw", "swingersnsfw", "swingersr4r", "swipetostrip", "swordswallowers", "sybian", "sybila", "sydneysweeney__", "sydneysweeney_lust", "sydneysweeneygw", "syrendemer", "t4t_porn", "taboo_hentai_ai", "taboo_piss", "taboo_rp", "taboocaptions", "tailplug", "takerpov", "talentedblowjob", "talkedintoit", "tallgonewild", "tamilgw", "tampahotties", "tanlines_gone_wild", "tanningbedselfies", "tastefullyrevealing", "tastynsfwfeeder", "tatsumakihentai", "tattooart", "tattooed_redheads", "tattooedgirls", "tattooedgonewild", "tattooedsluts", "tattoogirls", "tattoonsfw", "tbulges", "tbutt", "teachersgonewild", "team_skeet", "teaseanddenial", "teasemepleaseme", "teasing", "teen1819gw", "teenbeauties", "teenbigtitsnsfw", "teenblow", "teencocksnew", "teencuckolding", "teencutiesnsfw", "teendicks_", "teengirlslover", "teengonehorny", "teenpussygw", "teenroyalty", "teensangels", "teenslutsusa", "teentitansporn", "teenwonderland", "telegram_123", "telegram_gone_wild", "telegram_slutty", "telegramgirls_nsfw", "telegramnsfw1818", "telugugw", "tennesseeswingers", "tentai", "tessafowler", "tetas_bonitasv2", "texansgonewild", "texas_church_wives", "texasonlysluts", "texasswingers", "texastittys", "tflop", "tgcumshots", "tgifs", "tgirl_feet", "tgirlbigcock", "tgirlnude", "tgirls", "tgirlscum", "tgirlsgettinghard", "tgirlsluts", "tgirlsporn", "tgirltemple", "tgooner", "thai_xxx", "thaibabe", "thatbounce", "thatsthespot", "the_best_nsfw_gifs", "the_best_pussy", "theartofthetease", "theblackeddominion", "thebullwins", "thebweroticgallery", "thedolls", "theeroticsalon", "thefemalemuscles", "thefullbush", "thegaylibrary", "thegirlnextdoornsfw", "thegirltheboobs", "thegirlthegape", "thegirlthepussy", "thegoldenage", "thegorillagrip", "thehotwifehub", "thehuns", "thelesbiandominion", "thelostwoods", "thelustygrandmas", "themilfmafia", "themilfnextdoor", "themilfshow", "theonesyoulustover", "theperfectnude", "theperfectwife", "thepose", "theposehq", "therareones", "theratio", "thesextourist_nsfw", "thesexytiktokers", "thestartofus", "thetartpaper", "thethiccness", "thetransdominion", "theunderboob", "theunderbun", "theystayon", "thiccbentover", "thiccerthanyouthought", "thiccfemboiss", "thicctranswomen", "thiccurvy", "thick", "thick_hentai", "thickandcurves", "thickanddelicious", "thickandslimthick", "thickchicksgw", "thickcurvyexotic", "thickdick", "thicker", "thickfat", "thickfit", "thickgeorgiamoms", "thickgothgirls", "thickhips", "thickhotties_", "thickinfluencersnsfw", "thickloads", "thicklocalmilfs", "thickmom", "thickncurvy", "thicknessappreciaton", "thickredheads", "thicksloppycreamy", "thicksub", "thicktv", "thickwhitegirls", "thickwifegonewild", "thigh", "thighdeology", "thighfucking", "thighgapx", "thighhighhentai", "thighhighs", "thighjobhentai", "thighs", "thighzone", "thinclothing", "things_in_pussies", "thong", "thongbasedbikinis", "thongbj", "thongs", "thongtanlines", "thotsdailyx", "threesome", "threesomesnsfw", "throatfucked", "throatpiemasters", "throatpussy", "throatthots", "throbbingcim", "throughthefly", "tidybush", "tiedupandfucked", "tigerstripes", "tight_shorts", "tightdresses", "tightpussygirls", "tights", "tightsfetish", "tightshorts", "tightskirts", "tightsqueeze", "tiktok_ass", "tiktok_gif", "tiktok_tits", "tiktokchallenge", "tiktokclap3", "tiktokfeet", "tiktoknsfw", "tiktokporn", "tiktokpornposts", "tiktoksweets", "tiktokthots", "tiktokversusreality", "timestop", "tinder_nsfw", "tiny18_21", "tinycollegegirls", "tinyhardbody", "tinynymphs", "tinysizequeens", "tinytightasses", "tinytits", "tinytitsarebeautiful", "tipofmypenis", "titfuck", "titfuckblowjob", "titfuckheaven", "titpicsrequest", "tits", "tits4ever", "titsandasslovers", "titsasteroids", "titsbible", "titsinthewoods", "titsonastick", "titsoverdose", "titstouchingtits", "tittats", "titties", "tittorture", "titty_pics", "tittydrop", "tittyfuck", "tittyfucking", "tittyfuckingfriends", "toastedasses", "todays_panties", "toesucking", "tomboy_hentai", "tomboynsfw", "tomboysnsfw", "tongue_girls", "tonguekissingvids", "toobig", "toocuteforhardcore", "toocuteforporn", "topdownthong", "topless", "toplessinjeans", "toplessinpanties", "toplessinpublic", "topsandbottoms", "tori_black", "torontogonewild", "torpedotits", "tortas", "totalbabes", "totallystraight", "totalmilf", "totalpackage", "totalpackagemilf", "toysgw", "traffictits", "trainerfucks", "trans_cumshots", "trans_lovers", "transangel", "transbbws", "transboobs", "transbootyshaking", "transbreasttimelines", "transchastity", "transdebauchery", "transdiy", "transdoms", "transexplicit", "transfeet", "transfixed", "transforbbc", "transformation", "transgiirls", "transgirlass", "transgirlcumshot", "transgirlscum", "transgirlsdoitbest", "transgirlsrock", "transgirltrap", "transgoddesses", "transgonewild", "transgoonergirls", "transhentai", "transmascnsfw", "transporn", "transporners", "trap", "trapcuties", "trapgifs", "traphentai", "trapitos_lindos", "traps", "trapsack", "trapsarentgay", "trapsarentgay2", "trapsgonewild", "trapsgonewild2", "trashybonerseww", "traumatizedsluts2", "treesgonewild", "treeshplace", "tribandsquirt", "tributeladies", "tributeme", "trickedintoit", "trimmedshavedbush", "triplepenetration", "troubledteens101", "truebigdickstories", "truepawg", "truesph", "trukait_", "trulybigtits", "ts_domination", "ts_porn", "tsadmirer", "tsasshole", "tscantholdhercum", "tscum", "tsobsession", "tsonfm", "tsonm", "tspee", "tspetite", "tsridingwhilehard", "tssurprise", "tstops", "tsunadeporn", "tummyadmirers", "turkishceleb", "turkishcocks", "turkishonlyfans", "tweakersgonewild", "twentyplus", "twerk", "twerking", "twerkingplussizebbw", "twerkingporn", "twerkqueens", "twingirls", "twinkfemboyporn", "twinklove", "twinks", "twinksandtwunks", "twinksinstraightporn", "twinsnsfw", "twitchasians", "twitchgonewild_", "twitchgw", "twunks", "txgonewild", "uglybastardporn", "uhdnsfw", "ukamateur", "ukbabes", "ukcuckoldcommunity", "ukgirlsgonewild", "uksex", "uktrees", "uncensoredasian", "uncommonposes", "uncut", "uncut_cock", "uncutsofties", "underboob", "underbutt", "underhangers", "undertail", "undertoys", "underwaterbabes", "underweargw", "underwearteases", "undressinghentai", "unholygirls", "unicornswingers", "uniform_hentai", "uniformedmen", "uniformedwomen", "uniformfetish", "unratedpanda", "unsleepingnsfw", "unstable_diffusion", "unwantedfacial", "uofblack", "upherbutt", "upshorts", "upshortsnsfw", "upsidedownpineapples", "upskirt", "upskirthentai", "upskirtpanties", "upskirtspics", "upskirtthong", "upskirttwerk", "urfavbaddiies", "use_and_abuse_me", "usedpanties", "usedsocks", "usehisholes", "utgw", "vagina", "valentinanappi", "valericasteele", "valorantrule34", "vaping", "vaporents", "vch_piercing", "vegashookups", "vegasmeetme", "veinycockymen", "velmansfw", "ventihentai", "venustrans", "vergaslatinos", "verifiedamateurs", "verifiedfeet", "verifiedfeetgifs", "veronicaleal", "veronicarodriguez", "veteransgw", "vgb", "vibratororgasms", "victoriajune", "victoriasecretgw", "victoriassecretnsfw", "videogirlsnextdoor", "vinaskynsfw", "vindicta", "vintagebabes", "vintagecumshots", "vintagenude", "vintagesmut", "violet_starr", "violetmyers", "violetmyersxxx", "vipfeet", "viral_indian_mms", "virginiagonewild", "visiblepantielines", "vixen_com", "vlinesabsanddick", "volleyballgirls", "vore", "voyeurflash", "vrchaterp", "vrchatnsfw", "vrpornix", "vtuberlewds", "vulva", "waifus34", "waifusgonewild", "warhammer_smut", "washingtongw", "watchhermelt", "watchitforthecat", "watchitfortheplot", "waxpen", "webcamgirlsnsfw", "weddingringshowing", "weddingringsshowing", "wedgiegirls", "weightgainfetish", "weird_nsfw", "weirdboobs", "wellworn_bimbos", "westhoustonhot", "wetandmessy", "wetfetish", "wetlips", "wetoil", "wetpussys", "wetspot", "wettmelons", "wettshirtcontests", "wgbeforeafter", "whaletailfans", "whaletails", "whenitgoesinnsfw", "whipitout", "whipped_women", "whiptrax", "white_underwear", "whiteandthick", "whiteboiswholovebbc", "whiteboydiscussion", "whiteboysex", "whitecheeks", "whitechickslatindicks", "whitegirl_sucking_bbc", "whitegirlgoneblack", "whitegirlnudes", "whitegirlsnsfw", "whitegirltiktoks", "whitelingerie", "whitemenandasianboys", "whitetoes", "wholesomearaara", "wholesomehentai", "whooties", "whoredaughter", "whoredrobe", "whyevenwearanything", "widehipsnsfw", "wife", "wife_boobs", "wife_butt", "wife_getting_fucked", "wife_getting_ready_gw", "wife_gone_wild", "wife_on_display", "wife_sucking_cock", "wife_wants_to_be_seen", "wife_wants_tributes", "wifebrag", "wifebutt", "wifebutts", "wifelovesbigcock", "wifeporn", "wifesharefantasies", "wifesharing", "wifevideosnsfw", "wifevsslutwife", "wifewantstoplay", "wifey4bbc", "wildfemboys", "willowryderx", "winkingasshole", "winniethepoohing", "witcher_nsfw", "wivessecretselfies", "wombtattoos", "women_rate_cocks", "womenarethings", "womenbendingover", "womenofcolor", "womenofcolour", "womenofjapan", "womensupportsmisogyny", "womenwholovebbc", "wonderwomannsfw", "woodnymphs", "wordington", "workgonewild", "workoutgirls", "workoutnsfw", "worldcontents", "worldpolitics", "wouldufuckme", "wouldufuckmycurvywife", "wouldyoufuckmywife", "wrestlefap", "wrestlegirls", "wrestlingdivasera", "wrestlinghumiliation", "wtsstadamit", "wutheringwaveshentai", "xart", "xchangepill", "xcrazygirls", "xev_bellringer", "xrayhentai", "xsmallgirls", "xsomes", "xvideos", "xvr", "xxx", "xxxhdvideos", "xxxlegends", "yaoi", "yayamateurs", "yesyesyesno", "ygwbt", "yhivi", "yiff", "yiffcomics", "yiffgif", "yoga_shorts", "yogapants", "yogapantsleggings", "yogapantsnsfw", "yologirlsnetwork", "yolooutdoors", "youngaussiebabes", "younggirlsgonewild", "younggirlshugetits", "youngguysgonewild", "youngnudists", "youngslutsforoldpervs", "youngtopsolderbottoms", "yourdadsoldporn", "youreverydayhousewife", "yourfavonlyfans", "yournewfavoritegirl", "yourpornaddiction", "youtubepussy", "youtubetitties", "ytnsfw", "yuamikami", "yummyboobs", "yummygaybros", "yuri", "yurigif", "yurihentai", "yushinoda", "yvrgonewild", "zeldass", "zenlesszonensfw", "zerotwohentai", "zootopiaporn", "zulu_maidens", "zzzhentai_"]);

  // -------------------------------------------------------------------------
  // 1. URL Checks, Search Keyword Guard & Age-Gate Interception
  // -------------------------------------------------------------------------
  function _decList(arr, salt) {
    let out = '';
    for (let i = 0; i < arr.length; i++) {
      out += String.fromCharCode((arr[i] ^ ((i * 19 + salt) & 0xff)) & 0xff);
    }
    return out.split('|');
  }

  const _EXTRA_TERMS = _decList([
    41, 43, 2, 240, 238, 214, 223, 165, 144, 130, 112, 111, 83, 32, 32, 27, 15, 247, 198, 221,
    181, 182, 145, 98, 102, 85, 77, 53, 56, 27, 247, 244, 216, 194, 162, 136, 130, 126, 97, 67,
    47, 35, 29, 15, 243, 209, 217, 189, 175, 154, 120, 104, 84, 86, 56, 20, 17, 231, 254, 208,
    217, 161, 140, 154, 103, 113, 86, 56, 49, 25, 20, 242, 207, 217, 174, 177, 130, 113
  ], 0x4B);

  const _STEMS = _decList([
    3, 231, 238, 203, 195, 162, 138, 138, 101, 98, 95, 55, 49, 29, 1, 248, 198, 216, 189, 189,
    134, 126, 114, 71, 85, 43, 22, 29, 235, 254, 209, 178, 166, 138, 156, 63, 43, 78, 55, 61,
    15, 25, 248, 194, 196, 182, 191, 133, 112, 98, 80, 64, 60, 14, 0, 252, 231, 200, 178, 189,
    133, 150, 98, 71
  ], 0x73);

  const BLOCKED_SEARCH_TERMS = new Set([
    "nsfw", "porn", "porno", "xxx", "hentai", "ecchi", "ahegao", "doujin", "doujinshi", "yiff",
    "erotic", "erotica", "sexy", "gonewild", "nude", "nudes", "naked", "nudist", "nudism",
    "pawg", "pawgs", "pawgie", "thicc", "bbw", "ssbbw", "ebony", "milf", "milfs", "gilf", "gilfs",
    "dilf", "baddie", "baddies", "petite", "teen", "teens", "barelylegal",
    "boob", "boobs", "tit", "tits", "titties", "breasts", "cleavage", "nipple", "nipples", "areola",
    "areolas", "ass", "asses", "booty", "booties", "butt", "butts", "butthole", "asshole", "anus",
    "pussy", "pussies", "vagina", "cunt", "clit", "clitoris", "labia", "dick", "dicks", "cock",
    "cocks", "penis", "shaft", "balls", "testicles",
    "creampie", "creampies", "blowjob", "blowjobs", "deepthroat", "cuck", "cuckold", "cuckolding",
    "cum", "cumshot", "cumshots", "jizz", "facial", "facials", "bukkake", "gokkun", "gangbang",
    "orgy", "threesome", "hotwife", "bull", "swinger", "swingers", "handjob", "footjob", "titfuck",
    "rimjob", "rimming", "anal", "bdsm", "bondage", "fetish", "fetishes", "dominatrix", "domme",
    "submissive", "chastity", "spank", "spanking", "dildo", "dildos", "vibrator", "fleshlight",
    "masturbat", "masturbation", "orgasm", "orgasms", "squirt", "squirting", "grool", "pegging",
    "strapon", "voyeur", "exhibitionist", "flashing", "upskirt", "downblouse", "cameltoe", "shemale",
    "ladyboy", "transporn", "femboy", "femboys", "sissy", "sissies", "trap", "twink", "twinks",
    "crossdresser", "incest", "taboo", "breeding", "hucow", "futanari", "futa",
    "rule34", "r34", "redgifs", "erome", "onlyfans", "onlyfan", "fansly", "manyvids", "chaturbate",
    "cam4", "bongacams", "myfreecams", "camgirl", "camgirls", "camsoda", "fapello", "pornhub",
    "xvideos", "xnxx", "xhamster", "spankbang", "eporner", "scrolller",
    ..._EXTRA_TERMS
  ]);

  function isBlockedSearchQuery(query) {
    if (!query || typeof query !== 'string') return false;
    const tokens = query.toLowerCase().replace(/[^a-z0-9]/g, ' ').split(/\s+/);
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (!t) continue;
      if (BLOCKED_SEARCH_TERMS.has(t)) return true;
      if (t.endsWith('s') && t.length > 3 && BLOCKED_SEARCH_TERMS.has(t.slice(0, -1))) return true;
      if (t.endsWith('ies') && t.length > 4 && BLOCKED_SEARCH_TERMS.has(t.slice(0, -3) + 'y')) return true;
      if (typeof BLOCKED_SUBREDDITS !== 'undefined' && BLOCKED_SUBREDDITS.has(t)) return true;
    }
    const compact = query.toLowerCase().replace(/[^a-z0-9]/g, '').replace(/bustype[a-z0-9]*/g, '').replace(/bleach[a-z0-9]*anime/g, '').replace(/(?:unix|linux|food|earth|space|map|city|design|architecture|cable|room|history|art|car)porn/g, '');
    for (let j = 0; j < _STEMS.length; j++) {
      if (compact.includes(_STEMS[j])) return true;
    }
    return false;
  }

  function triggerRedditBlock(kind, reason, target) {
    if (typeof globalThis.__BlockerShowPopup === 'function') {
      globalThis.__BlockerShowPopup({
        kind: kind || 'keyword_rule',
        reason: reason || 'Keyword Blocked',
        safeExitUrl: 'https://www.reddit.com/',
        rule: target || '',
        policy: globalThis.__BlockerCachedPolicy || { popup_duration_secs: 5, theme: 'auto' }
      });
      return;
    }
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
      window.location.replace(chrome.runtime.getURL('blocked.html') + '?reason=' + encodeURIComponent(reason || 'Blocked by Blocker'));
      return;
    }
    window.location.replace('https://www.reddit.com/');
  }

  function cleanUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return rawUrl;
    try {
      const isRelative = !rawUrl.startsWith('http://') && !rawUrl.startsWith('https://');
      const u = new URL(rawUrl, 'https://www.reddit.com');
      let changed = false;

      if (u.pathname.startsWith('/search')) {
        const q = u.searchParams.get('q');
        if (q && isBlockedSearchQuery(q)) {
          triggerRedditBlock('keyword_rule', 'Keyword Blocked', q);
          return 'https://www.reddit.com/';
        }
      }
      if (u.pathname.startsWith('/r/')) {
        const sub = (u.pathname.split('/')[2] || '').toLowerCase();
        if (sub && isBlockedSearchQuery(sub)) {
          triggerRedditBlock('keyword_rule', 'Keyword Blocked', sub);
          return 'https://www.reddit.com/';
        }
      }

      const params = u.searchParams;
      if (params.get('type') === 'media' || params.get('type') === 'video') {
        params.delete('type');
        changed = true;
      }
      if (params.has('include_over_18')) {
        params.delete('include_over_18');
        changed = true;
      }
      if (params.has('nsfw')) {
        params.delete('nsfw');
        changed = true;
      }
      if (!changed) return rawUrl;
      if (isRelative) {
        return u.pathname + (u.search ? u.search : '') + (u.hash ? u.hash : '');
      }
      return u.toString();
    } catch (_) {
      return rawUrl
        .replace(/([?&])type=(?:media|video)(&|$)/g, '$1')
        .replace(/([?&])include_over_18=[^&]*(&|$)/g, '$1')
        .replace(/([?&])nsfw=[^&]*(&|$)/g, '$1')
        .replace(/\?&/, '?')
        .replace(/[?&]$/, '');
    }
  }

  function checkUrlAndAgeGate() {
    const path = (window.location.pathname || '').toLowerCase();
    const search = window.location.search || '';

    // Direct age gate or blocked subreddit URL
    if (path.startsWith('/over18') || path.startsWith('/r/over18')) {
      window.location.replace('https://www.reddit.com/');
      return;
    }
    if (path.startsWith('/r/')) {
      const sub = (path.split('/')[2] || '').toLowerCase();
      if (sub && (BLOCKED_SUBREDDITS.has(sub) || isBlockedSearchQuery(sub))) {
        triggerRedditBlock('keyword_rule', 'Keyword Blocked', sub);
        return;
      }
    }

    // Check search queries for blocked keywords and strip mature/media flags
    if (path.startsWith('/search')) {
      const params = new URLSearchParams(search);
      const q = params.get('q');
      if (q && isBlockedSearchQuery(q)) {
        triggerRedditBlock('keyword_rule', 'Keyword Blocked', q);
        return;
      }

      if (params.get('type') === 'media' || params.get('type') === 'video' || params.has('include_over_18') || params.has('nsfw')) {
        const cleaned = cleanUrl(window.location.href);
        if (cleaned !== window.location.href) {
          window.location.replace(cleaned);
          return;
        }
      }
    }
  }
  checkUrlAndAgeGate();

  // -------------------------------------------------------------------------
  // 2. Server Sync Helper
  // -------------------------------------------------------------------------
  function isSettingsPage() {
    const path = (window.location.pathname || '').toLowerCase();
    return path.startsWith('/settings') || path.startsWith('/prefs');
  }

  let lastSync = 0;
  function syncServerPrefs() {
    const now = Date.now();
    if (now - lastSync < 30000) return;
    lastSync = now;

    const payload = JSON.stringify({
      over_18: false,
      search_include_over_18: false,
      label_nsfw: true,
      no_profanity: true,
      media_preview: 'partial'
    });

    try {
      fetch('https://www.reddit.com/api/v1/me/prefs', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: payload
      }).catch(function() {});
    } catch (_) {}
  }

  // -------------------------------------------------------------------------
  // 3. Recursive Open Shadow DOM & Composed DOM Helpers
  // -------------------------------------------------------------------------
  function walkAllNodesAndShadows(root, callback) {
    if (!root) return;
    callback(root);
    if (root.shadowRoot) {
      walkAllNodesAndShadows(root.shadowRoot, callback);
    }
    const children = root.childNodes;
    if (children) {
      for (let i = 0; i < children.length; i++) {
        walkAllNodesAndShadows(children[i], callback);
      }
    }
  }

  function querySelectorAllDeep(selector, rootNode) {
    const root = rootNode || document.documentElement || document;
    const matches = [];
    walkAllNodesAndShadows(root, function(node) {
      if (node.nodeType === Node.ELEMENT_NODE && node.querySelectorAll) {
        try {
          const res = node.querySelectorAll(selector);
          for (let i = 0; i < res.length; i++) {
            matches.push(res[i]);
          }
        } catch (_) {}
      }
    });
    return matches;
  }

  function getComposedParent(node) {
    if (!node) return null;
    if (node.parentElement) return node.parentElement;
    if (node.parentNode && node.parentNode.nodeType !== Node.DOCUMENT_FRAGMENT_NODE && node.parentNode.nodeType !== Node.DOCUMENT_NODE) {
      return node.parentNode;
    }
    const root = node.getRootNode ? node.getRootNode() : null;
    if (root && root.host) return root.host;
    return null;
  }

  const observedRoots = new WeakSet();
  function observeAllShadowRoots(rootNode, callback) {
    walkAllNodesAndShadows(rootNode || document.documentElement, function(node) {
      if (node.shadowRoot && !observedRoots.has(node.shadowRoot)) {
        observedRoots.add(node.shadowRoot);
        try {
          const obs = new MutationObserver(callback);
          obs.observe(node.shadowRoot, {
            childList: true,
            subtree: true,
            attributes: true
          });
        } catch (_) {}
      }
    });
  }

  // -------------------------------------------------------------------------
  // 4. Text Normalization & Setting Matching
  // -------------------------------------------------------------------------
  function normalizeText(str) {
    if (!str || typeof str !== 'string') return '';
    return str
      .replace(/[\u2018\u2019\u201A\u201B']/g, "'")
      .replace(/[\u201C\u201D\u201E\u201F"]/g, '"')
      .replace(/[\u00a0\s]+/g, ' ')
      .trim()
      .toLowerCase();
  }

  function isMatureSettingText(str) {
    const t = normalizeText(str);
    if (!t) return false;
    return (
      t.includes("show mature content") ||
      t.includes("mature content (i'm over 18)") ||
      t.includes("see mature and adult content") ||
      t.includes("adult content") ||
      t.includes("willing to view adult content") ||
      t.includes("search_include_over_18") ||
      t.includes("over 18 (mature") ||
      t.includes("i am over eighteen years old")
    );
  }

  // -------------------------------------------------------------------------
  // 5. Locking Routine for Mature Content Controls & Row Wrappers
  // -------------------------------------------------------------------------
  const LOCK_EVENTS = [
    'click', 'mousedown', 'mouseup', 'pointerdown', 'pointerup',
    'touchstart', 'touchend', 'keydown', 'keyup', 'change', 'input'
  ];

  function eventStopper(e) {
    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();
    return false;
  }

  function attachBlockers(el) {
    if (!el || el.nodeType !== Node.ELEMENT_NODE) return;
    if (el.getAttribute('data-blocker-locked') === 'true') return;
    el.setAttribute('data-blocker-locked', 'true');
    for (let i = 0; i < LOCK_EVENTS.length; i++) {
      el.addEventListener(LOCK_EVENTS[i], eventStopper, true);
    }
  }

  function isControlChecked(el) {
    if (!el) return false;
    return (
      el.checked === true ||
      el.getAttribute('aria-checked') === 'true' ||
      el.hasAttribute('checked') ||
      el.getAttribute('value') === 'true' ||
      (el.classList && el.classList.contains('button-checked'))
    );
  }

  function lockMatureControl(control, row) {
    if (!control || control.nodeType !== Node.ELEMENT_NODE) return;

    const wasChecked = isControlChecked(control);

    // Force control OFF in UI
    control.checked = false;
    control.removeAttribute('checked');
    control.setAttribute('aria-checked', 'false');
    control.setAttribute('value', 'false');
    if (control.classList) control.classList.remove('button-checked');

    // Permanently disable and visually lock the control
    control.disabled = true;
    control.setAttribute('disabled', 'true');
    control.setAttribute('aria-disabled', 'true');
    control.setAttribute('tabindex', '-1');

    control.style.setProperty('pointer-events', 'none', 'important');
    control.style.setProperty('opacity', '0.4', 'important');
    control.style.setProperty('cursor', 'not-allowed', 'important');

    attachBlockers(control);

    // Pierce into shadow root of custom element switch (e.g. faceplate-switch, shreddit-switch)
    if (control.shadowRoot) {
      const inner = control.shadowRoot.querySelectorAll('button, input, [role="switch"], div');
      for (let i = 0; i < inner.length; i++) {
        const item = inner[i];
        if (item.tagName === 'BUTTON' || item.tagName === 'INPUT' || item.getAttribute('role') === 'switch') {
          item.checked = false;
          item.setAttribute('aria-checked', 'false');
          item.disabled = true;
          item.setAttribute('disabled', 'true');
          item.setAttribute('aria-disabled', 'true');
          item.style.setProperty('pointer-events', 'none', 'important');
          item.style.setProperty('opacity', '0.4', 'important');
          item.style.setProperty('cursor', 'not-allowed', 'important');
          attachBlockers(item);
        }
      }
    }

    // Lock the enclosing row/container so clicking anywhere in the row does nothing
    if (row && row.nodeType === Node.ELEMENT_NODE) {
      row.style.setProperty('cursor', 'not-allowed', 'important');
      attachBlockers(row);
    }

    // Only sync if the control was actually found enabled
    if (wasChecked) {
      syncServerPrefs();
    }
  }

  // -------------------------------------------------------------------------
  // 6. Settings Page Scanner & Row Traversal
  // -------------------------------------------------------------------------
  function enforceRedditSettingsLockout() {
    checkUrlAndAgeGate();
    if (!isSettingsPage()) return;

    // Strategy 1: Explicit known selectors across all shadow roots
    const explicitSelectors = [
      'faceplate-switch[name="over_18"]',
      'shreddit-switch[name="over_18"]',
      'faceplate-switch[name="search_include_over_18"]',
      'shreddit-switch[name="search_include_over_18"]',
      'input[name="over_18"]',
      'input[name="search_include_over_18"]',
      '#over_18',
      '#search_include_over_18',
      '[data-testid*="over_18" i]',
      '[data-testid*="over18" i]'
    ];

    for (let s = 0; s < explicitSelectors.length; s++) {
      const found = querySelectorAllDeep(explicitSelectors[s]);
      for (let i = 0; i < found.length; i++) {
        let parentRow = getComposedParent(found[i]);
        lockMatureControl(found[i], parentRow);
      }
    }

    // Strategy 2: Scan all nodes across composed tree for mature setting text
    walkAllNodesAndShadows(document.documentElement, function(node) {
      if (!node) return;

      let isMatch = false;
      if (node.nodeType === Node.TEXT_NODE) {
        if (isMatureSettingText(node.nodeValue)) {
          isMatch = true;
        }
      } else if (node.nodeType === Node.ELEMENT_NODE) {
        const ariaLabel = node.getAttribute('aria-label') || '';
        if (isMatureSettingText(ariaLabel)) {
          isMatch = true;
        } else if (node.childNodes && node.childNodes.length === 1 && node.childNodes[0].nodeType === Node.TEXT_NODE) {
          if (isMatureSettingText(node.textContent)) {
            isMatch = true;
          }
        }
      }

      if (isMatch) {
        let curr = node;
        for (let depth = 0; depth < 10 && curr && curr !== document.body && curr !== document.documentElement; depth++) {
          const switches = querySelectorAllDeep(
            'faceplate-switch, shreddit-switch, [role="switch"], button[role="switch"], input[type="checkbox"], input[name="over_18"], input#over_18, button',
            curr
          );

          if (switches.length > 0) {
            for (let k = 0; k < switches.length; k++) {
              lockMatureControl(switches[k], curr);
            }
            break;
          }
          curr = getComposedParent(curr);
        }
      }
    });

    // Strategy 3: Dismiss and block any mature confirmation modals
    interceptAndDismissMatureModals();
  }

  // -------------------------------------------------------------------------
  // 7. Modal Interceptor & Auto-Dismissal
  // -------------------------------------------------------------------------
  function interceptAndDismissMatureModals() {
    const modals = querySelectorAllDeep('faceplate-modal, dialog, [role="dialog"], div.modal');
    for (let i = 0; i < modals.length; i++) {
      const modal = modals[i];
      const text = normalizeText(modal.textContent || '');
      if (
        text.includes("mature content") ||
        text.includes("confirm you're over 18") ||
        text.includes("to update your settings to show mature content") ||
        text.includes("you must be 18+") ||
        text.includes("nsfw community")
      ) {
        // Immediately hide and block any confirmation button (e.g. "Yes, I'm Over 18")
        const buttons = modal.querySelectorAll('button, [role="button"], a');
        for (let b = 0; b < buttons.length; b++) {
          const btn = buttons[b];
          const btnText = normalizeText(btn.textContent || '');
          if (btnText.includes("yes") || btnText.includes("over 18") || btnText.includes("confirm") || btnText.includes("i'm over 18")) {
            btn.style.setProperty('display', 'none', 'important');
            btn.style.setProperty('pointer-events', 'none', 'important');
            attachBlockers(btn);
          }
        }

        // Close and remove the modal
        try {
          if (typeof modal.close === 'function') modal.close();
        } catch (_) {}
        modal.style.setProperty('display', 'none', 'important');
        modal.style.setProperty('visibility', 'hidden', 'important');
        modal.style.setProperty('pointer-events', 'none', 'important');
        modal.setAttribute('hidden', '');
        modal.remove();

        // Remove backdrops
        const backdrops = querySelectorAllDeep('faceplate-backdrop, div[data-part="backdrop"], div.modal-backdrop');
        for (let bd = 0; bd < backdrops.length; bd++) {
          backdrops[bd].remove();
        }

        syncServerPrefs();
      }
    }
  }

  // -------------------------------------------------------------------------
  // 8. Feed Filtering & Search Media Removal
  // -------------------------------------------------------------------------
  function removeSearchMedia() {
    const path = (window.location.pathname || '').toLowerCase();
    if (!path.startsWith('/search')) return;

    // 1. Remove Media & Video tabs from search navigation
    const mediaTabLinks = document.querySelectorAll(
      'a[href*="type=media"], a[href*="type=video"]'
    );
    for (let i = 0; i < mediaTabLinks.length; i++) {
      const link = mediaTabLinks[i];
      const tabWrapper = link.closest('rpl-tab, faceplate-tab, li, [role="tab"]') || link;
      tabWrapper.remove();
    }

    const allTabs = document.querySelectorAll(
      'shreddit-search-tabs [role="tab"], shreddit-search-tabs rpl-tab, shreddit-search-tabs faceplate-tab, [role="tablist"] [role="tab"]'
    );
    for (let i = 0; i < allTabs.length; i++) {
      const txt = (allTabs[i].textContent || '').trim().toLowerCase();
      if (txt === 'media' || txt === 'videos' || txt === 'media / video') {
        allTabs[i].remove();
      }
    }

    // 2. Remove Media search feeds, carousels, and grid sections
    const mediaContainers = document.querySelectorAll(
      'shreddit-feed[type="media"], shreddit-feed[type="video"], shreddit-media-search-results, ' +
      '[data-testid="search-media-tab-results"], [data-testid="search-media-carousel"], ' +
      '[data-testid="media-tab"], [data-testid="search-media"], [data-testid="media-feed"], ' +
      '[data-testid*="media-carousel" i], [data-testid*="media-grid" i], [data-testid*="search-media" i], ' +
      'shreddit-async-loader[bundlename*="media_search"], shreddit-async-loader[bundlename*="search_media"]'
    );
    for (let i = 0; i < mediaContainers.length; i++) {
      mediaContainers[i].remove();
    }

    // 3. Remove any section or carousel with header "Media"
    const headings = document.querySelectorAll('h2, h3, [role="heading"]');
    for (let i = 0; i < headings.length; i++) {
      const h = headings[i];
      const txt = (h.textContent || '').trim().toLowerCase();
      if (txt === 'media' || txt === 'media results' || txt === 'top media') {
        const section = h.closest('section, div[data-testid], shreddit-feed') || h.parentElement;
        if (section && section !== document.body && section !== document.documentElement) {
          section.remove();
        }
      }
    }
  }

  function filterFeedPosts() {
    const posts = document.querySelectorAll('shreddit-post, div[data-subreddit-prefixed-name]');
    for (let i = 0; i < posts.length; i++) {
      const el = posts[i];
      const subAttr = el.getAttribute('subreddit-prefixed-name') || el.getAttribute('data-subreddit-name') || '';
      const sub = subAttr.replace(/^r\//i, '').toLowerCase();
      if (sub && (BLOCKED_SUBREDDITS.has(sub) || isBlockedSearchQuery(sub))) {
        el.remove();
        continue;
      }
      const title = (el.getAttribute('post-title') || '').toLowerCase();
      if (title && isBlockedSearchQuery(title)) {
        el.remove();
        continue;
      }
      if (el.hasAttribute('nsfw') || el.getAttribute('data-nsfw') === 'true' || el.querySelector('svg[icon-name="nsfw"]')) {
        el.remove();
        continue;
      }
    }

    removeSearchMedia();
  }

  // Capture-phase click interceptor for search media links
  document.addEventListener('click', function(e) {
    const a = e.target && e.target.closest ? e.target.closest('a') : null;
    if (a && a.href) {
      if (a.href.includes('type=media') || a.href.includes('type=video')) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        const cleaned = cleanUrl(a.href);
        if (window.location.href !== cleaned) {
          window.location.replace(cleaned);
        }
        return false;
      }
    }
  }, true);

  // -------------------------------------------------------------------------
  // 9. CSS Injection for Feed NSFW, Search Media Tabs & Mature Controls
  // -------------------------------------------------------------------------
  const redditCSS = `
    /* Permanently visually lock mature content switch if present */
    faceplate-switch[name="over_18"],
    shreddit-switch[name="over_18"],
    input[name="over_18"],
    input#over_18,
    [data-testid*="over_18" i],
    [data-testid*="over18" i],
    [data-blocker-locked="true"] {
      pointer-events: none !important;
      opacity: 0.4 !important;
      cursor: not-allowed !important;
    }

    /* Instantly hide mature content confirmation modal */
    faceplate-modal:has([data-testid*="age-gate"]),
    [data-testid="age-gate"],
    #over18-warning {
      display: none !important;
      visibility: hidden !important;
      pointer-events: none !important;
    }

    /* Hide Reddit Search Media & Video Tabs */
    a[href*="type=media"],
    a[href*="type=video"],
    rpl-tab:has(a[href*="type=media"]),
    rpl-tab:has(a[href*="type=video"]),
    faceplate-tab:has(a[href*="type=media"]),
    faceplate-tab:has(a[href*="type=video"]),
    li:has(> a[href*="type=media"]),
    li:has(> a[href*="type=video"]),
    div:has(> a[href*="type=media"]),
    div:has(> a[href*="type=video"]),
    [role="tab"]:has(a[href*="type=media"]),
    [role="tab"]:has(a[href*="type=video"]) {
      display: none !important;
      visibility: hidden !important;
      pointer-events: none !important;
      width: 0 !important;
      height: 0 !important;
      margin: 0 !important;
      padding: 0 !important;
      overflow: hidden !important;
    }

    /* Hide Reddit Search Media Feeds, Carousels, and Grid Results */
    shreddit-feed[type="media"],
    shreddit-feed[type="video"],
    shreddit-media-search-results,
    shreddit-async-loader[bundlename*="media_search"],
    shreddit-async-loader[bundlename*="search_media"],
    div[data-testid="search-media-tab-results"],
    div[data-testid="search-media-carousel"],
    div[data-testid="media-tab"],
    div[data-testid="search-media"],
    div[data-testid="media-feed"],
    div[data-testid*="media-carousel" i],
    div[data-testid*="media-grid" i],
    div[data-testid*="search-media" i],
    section:has(> div[data-testid*="media" i]),
    div:has(> shreddit-feed[type="media"]),
    div:has(> shreddit-feed[type="video"]) {
      display: none !important;
      visibility: hidden !important;
      pointer-events: none !important;
      width: 0 !important;
      height: 0 !important;
      margin: 0 !important;
      padding: 0 !important;
      overflow: hidden !important;
    }

    /* Hide NSFW feed posts */
    shreddit-post[nsfw],
    shreddit-post:has(svg[icon-name="nsfw"]),
    div[data-nsfw="true"],
    div[data-subreddit-nsfw="true"] {
      display: none !important;
      visibility: hidden !important;
    }
  `;

  function injectRedditStyles() {
    if (document.getElementById('blocker-reddit-shield-style')) return;
    const st = document.createElement('style');
    st.id = 'blocker-reddit-shield-style';
    st.textContent = redditCSS;
    const target = document.head || document.documentElement;
    if (target) target.appendChild(st);
  }
  injectRedditStyles();

  // -------------------------------------------------------------------------
  // 10. Observer & Lifecycle Hookup (Debounced & Route-Gated)
  // -------------------------------------------------------------------------
  function runShieldCycle() {
    injectRedditStyles();
    checkUrlAndAgeGate();
    if (isSettingsPage()) {
      enforceRedditSettingsLockout();
    }
    filterFeedPosts();
  }

  let scheduleTimer = null;
  function scheduleShieldRun() {
    if (scheduleTimer) return;
    scheduleTimer = setTimeout(function() {
      scheduleTimer = null;
      runShieldCycle();
    }, 200);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', runShieldCycle);
  } else {
    runShieldCycle();
  }

  const mainObserver = new MutationObserver(function() {
    scheduleShieldRun();
  });
  mainObserver.observe(document.documentElement, {
    childList: true,
    subtree: true
  });

  // Light periodic safety check every 2.5 seconds (idle)
  setInterval(runShieldCycle, 2500);
})();
