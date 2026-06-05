import re

# Common separators between words in passphrases
_SEPARATORS = r"[\s\-_\.\/\\|,;:+~]"

# Top ~1500 common English words (compact subset covering real passphrases)
_COMMON_WORDS: frozenset[str] = frozenset([
    "the","be","to","of","and","a","in","that","have","it","for","not","on",
    "with","he","as","you","do","at","this","but","his","by","from","they",
    "we","say","her","she","or","an","will","my","one","all","would","there",
    "their","what","so","up","out","if","about","who","get","which","go","me",
    "when","make","can","like","time","no","just","him","know","take","people",
    "into","year","your","good","some","could","them","see","other","than",
    "then","now","look","only","come","its","over","think","also","back","after",
    "use","two","how","our","work","first","well","way","even","new","want",
    "because","any","these","give","day","most","us","great","between","need",
    "large","often","hand","high","place","hold","turn","keep","children","side",
    "red","blue","green","black","white","small","large","big","old","young",
    "cat","dog","horse","cow","bird","fish","tree","house","door","window",
    "water","fire","earth","wind","air","sun","moon","star","sky","cloud",
    "rain","snow","mountain","river","ocean","forest","field","road","city",
    "apple","banana","orange","grape","lemon","mango","cherry","berry","peach",
    "bread","butter","cheese","coffee","sugar","honey","milk","cream","juice",
    "table","chair","floor","wall","roof","light","dark","hard","soft","warm",
    "cold","fast","slow","long","short","deep","wide","happy","sad","angry",
    "brave","calm","dark","dead","easy","evil","fair","fake","fame","fast",
    "fear","feel","fell","felt","find","fine","fire","firm","flag","flat",
    "flew","flow","foam","fold","fond","fool","foot","ford","fore","fork",
    "form","fort","foul","four","free","frog","from","fuel","full","fund",
    "fury","fuse","gain","game","gate","gave","gaze","gear","germ","gift",
    "girl","give","glad","glow","glue","goal","goat","gold","golf","gone",
    "gong","good","gray","grew","grid","grim","grip","grit","grow","gulf",
    "gust","hair","half","hall","halt","harm","harp","hart","hash","haul",
    "hawk","head","heal","heap","hear","heat","heel","hell","helm","help",
    "hero","hill","hint","hire","hive","hold","hole","holy","home","hood",
    "hook","hope","horn","hose","host","hour","hunt","hurt","icon","idea",
    "idle","inch","iron","isle","item","jade","jail","jest","join","joke",
    "jump","junk","jury","just","keen","kept","kick","kind","king","kiss",
    "kite","knee","knew","knit","knob","knot","know","lace","lack","laid",
    "lake","lamb","lamp","land","lane","last","late","lead","leaf","lean",
    "leap","left","lend","lens","lent","less","lick","life","lift","link",
    "lion","list","live","load","loan","lock","loft","lone","loop","lord",
    "lore","lose","loss","lost","loud","love","luck","lung","lure","lurk",
    "mace","made","mail","main","male","mall","malt","mane","mare","mark",
    "mars","mast","mate","math","maze","meal","mean","meat","meet","melt",
    "memo","mere","mesh","mild","mile","mill","mime","mind","mine","mint",
    "mist","moat","mode","mole","molt","monk","mood","more","morn","most",
    "moth","move","muck","muse","mute","myth","nail","name","navy","near",
    "neck","nest","next","nice","nick","nine","node","none","noon","norm",
    "nose","note","noun","nude","null","oath","obey","odds","omen","open",
    "orca","oven","over","page","paid","pain","pale","palm","park","part",
    "past","path","pave","pawn","peak","peel","peer","pelt","pend","pest",
    "pick","pier","pike","pile","pine","pink","pipe","pity","plan","play",
    "plot","plow","plum","plus","poet","pole","poll","pond","pool","poor",
    "port","pose","post","pour","pray","prey","prim","prod","prop","pull",
    "pump","pure","push","quit","race","rack","rage","raid","rail","rank",
    "rare","rave","read","real","reed","reef","reel","rein","rely","rent",
    "rest","rice","rich","ride","rift","ring","riot","rise","risk","rite",
    "roam","roar","robe","rock","role","roll","room","root","rope","rose",
    "rout","rove","ruin","rule","rush","rust","safe","sage","sail","sake",
    "sale","salt","same","sand","sane","sang","sank","sash","save","scan",
    "scar","seal","seam","seat","seed","seek","seem","seep","self","sell",
    "send","sent","shed","ship","shop","shot","show","shut","silk","sill",
    "sing","sink","site","size","skin","slip","slot","slow","slug","snap",
    "snip","snow","soak","soar","sock","soil","sole","some","song","soot",
    "sort","soul","soup","sour","span","spar","spin","spit","spot","spur",
    "stab","stem","step","stir","stop","strap","stub","such","suit","sung",
    "sunk","surf","swam","swap","swat","sway","swim","swum","tale","tall",
    "tame","tang","task","taut","team","tear","tell","tend","tent","term",
    "test","text","than","that","them","then","they","thin","this","thorn",
    "thus","tide","tied","tier","tile","till","tilt","tiny","tire","toad",
    "told","toll","tomb","tome","tone","tong","tore","torn","toss","town",
    "trap","tray","trim","trip","true","tube","tuck","tuft","tuna","tune",
    "turf","tusk","twig","type","unit","upon","used","user","vain","vale",
    "vane","vary","vast","veil","vein","very","vest","view","vile","vine",
    "void","volt","vow","wade","wage","wake","walk","ward","warm","warp",
    "wart","wave","wear","weed","week","well","went","were","west","what",
    "when","whip","whom","wick","wide","wife","wild","wilt","wine","wing",
    "wink","wire","wise","wish","with","woke","wolf","womb","wood","wore",
    "worm","worn","wove","wrap","wren","writ","yard","yarn","yawn","year",
    "yell","your","zeal","zero","zone","zoom",
    # Animals often used in passphrases
    "tiger","eagle","shark","snake","whale","zebra","panda","koala","llama",
    "bison","crane","otter","raven","viper","moose","tapir","gecko","finch",
    "trout","robin","quail","magpie","falcon","jaguar","walrus","badger",
    "beaver","coyote","donkey","ferret","gibbon","iguana","lizard","parrot",
    "pigeon","rabbit","turtle","weasel","beetle","butter","canary","condor",
    # Colors
    "purple","yellow","silver","golden","scarlet","crimson","violet","indigo",
    "maroon","teal","coral","ivory","khaki","olive","amber","azure","beige",
    # Common adjectives in passphrases
    "correct","battery","staple","horse","login","secure","random","strong",
    "simple","tricky","bright","clever","mighty","silent","frozen","broken",
    "hidden","golden","silver","ancient","modern","cosmic","electric","thunder",
    "crystal","shadow","phantom","mystic","hollow","hollow","narrow","bitter",
    "gentle","tender","fierce","savage","divine","mortal","eternal","lonely",
])


def detect_passphrase(password: str) -> dict:
    """
    Detect if a password is a multi-word passphrase.
    Returns detection result and word count.
    """
    # Split on common separators
    parts = re.split(_SEPARATORS, password.lower())
    parts = [p for p in parts if p]  # remove empty strings

    if len(parts) < 3:
        return {"is_passphrase": False, "word_count": 0, "separator": None}

    # Count how many parts are real words
    real_words = sum(1 for p in parts if p in _COMMON_WORDS)
    ratio = real_words / len(parts)

    # Need at least 3 parts and 60% recognised as words
    if ratio >= 0.6 and len(parts) >= 3:
        # Detect separator used
        sep_match = re.search(_SEPARATORS, password)
        separator = sep_match.group(0) if sep_match else " "
        return {
            "is_passphrase": True,
            "word_count": len(parts),
            "separator": separator,
        }

    return {"is_passphrase": False, "word_count": 0, "separator": None}


def passphrase_score(word_count: int) -> int:
    """
    Score a passphrase based on word count.
    3 words = fair, 4 words = strong, 5+ words = very strong baseline.
    """
    if word_count < 3:
        return 0
    if word_count == 3:
        return 45
    if word_count == 4:
        return 65
    if word_count == 5:
        return 80
    return 90
