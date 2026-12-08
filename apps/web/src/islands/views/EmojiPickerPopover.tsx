import {
  cn,
  Popover,
  PopoverPopup,
  PopoverPortal,
  PopoverPositioner,
  PopoverTrigger,
} from "@tower/ui";
import { Search, X } from "lucide-react";
import { type ReactNode, useMemo, useRef, useState } from "react";

export const QUICK_REACTIONS = ["👍", "🚀", "✅", "👀"] as const;

type EmojiCategoryId = "smileys" | "gestures" | "celebration" | "work" | "symbols" | "objects";

type EmojiTuple = readonly [emoji: string, name: string, keywords: string];

interface EmojiCategory {
  id: EmojiCategoryId;
  label: string;
  icon: string;
  items: readonly EmojiTuple[];
}

const EMOJI_CATEGORIES: readonly EmojiCategory[] = [
  {
    id: "smileys",
    label: "Smileys",
    icon: "😀",
    items: [
      ["😀", "Grinning face", "happy smile grin joy"],
      ["😄", "Smiling face with open mouth", "happy laugh grin"],
      ["😂", "Face with tears of joy", "laugh lol haha funny"],
      ["🤣", "Rolling on the floor laughing", "rofl lmao laugh funny"],
      ["😊", "Smiling face with smiling eyes", "blush warm happy"],
      ["🙂", "Slightly smiling face", "ok smile fine"],
      ["😉", "Winking face", "wink playful"],
      ["😍", "Smiling face with heart-eyes", "love heart adore"],
      ["🥰", "Smiling face with hearts", "love cute adore"],
      ["🤩", "Star-struck", "wow amazing excited star"],
      ["😎", "Smiling face with sunglasses", "cool chill shades"],
      ["🤔", "Thinking face", "think hmm wonder consider"],
      ["🤨", "Face with raised eyebrow", "skeptical doubt hmm"],
      ["😐", "Neutral face", "meh blank poker"],
      ["🙄", "Face with rolling eyes", "eyeroll ugh"],
      ["😮", "Face with open mouth", "wow surprised gasp"],
      ["🤯", "Exploding head", "mindblown wow shocked"],
      ["😅", "Grinning face with sweat", "phew relief nervous"],
      ["😬", "Grimacing face", "awkward yikes eek"],
      ["😢", "Crying face", "sad tear"],
      ["😭", "Loudly crying face", "sob sad laugh"],
      ["😤", "Face with steam from nose", "triumph frustrated"],
      ["😡", "Pouting face", "angry mad"],
      ["😴", "Sleeping face", "sleep tired zzz"],
      ["🥳", "Partying face", "party celebrate birthday"],
      ["🤓", "Nerd face", "geek smart glasses"],
      ["🫠", "Melting face", "melt awkward heat"],
      ["🫡", "Saluting face", "salute respect aye"],
      ["🤗", "Hugging face", "hug warm thanks"],
      ["🤭", "Face with hand over mouth", "oops giggle"],
    ],
  },
  {
    id: "gestures",
    label: "Gestures",
    icon: "👋",
    items: [
      ["👍", "Thumbs up", "yes ok approve like plus1 +1"],
      ["👎", "Thumbs down", "no disapprove minus1 -1"],
      ["👏", "Clapping hands", "clap bravo applause congrats"],
      ["🙌", "Raising hands", "hooray praise celebrate yay"],
      ["🙏", "Folded hands", "thanks please thankyou pray"],
      ["🤝", "Handshake", "deal agree partner"],
      ["👋", "Waving hand", "hello hi bye wave"],
      ["👌", "OK hand", "ok nice perfect"],
      ["✌️", "Victory hand", "peace two"],
      ["🤞", "Crossed fingers", "luck hope fingers"],
      ["💪", "Flexed biceps", "strong muscle power"],
      ["🫶", "Heart hands", "love care thanks"],
      ["🤙", "Call me hand", "shaka chill"],
      ["👆", "Backhand index pointing up", "up above this"],
      ["👇", "Backhand index pointing down", "down below"],
      ["👉", "Backhand index pointing right", "right next"],
      ["👈", "Backhand index pointing left", "left back"],
      ["✋", "Raised hand", "stop wait hi"],
      ["🫡", "Salute", "yes sir aye acknowledge"],
      ["👀", "Eyes", "look watching review seen"],
      ["🧠", "Brain", "smart idea think"],
      ["🫂", "People hugging", "hug support"],
      ["🙋", "Person raising hand", "me question volunteer"],
      ["🤦", "Person facepalming", "facepalm doh"],
      ["🤷", "Person shrugging", "shrug idk dunno"],
    ],
  },
  {
    id: "celebration",
    label: "Celebration",
    icon: "🎉",
    items: [
      ["🎉", "Party popper", "tada party celebrate congrats launch"],
      ["🎊", "Confetti ball", "confetti celebrate party"],
      ["🚀", "Rocket", "ship launch deploy fast"],
      ["🔥", "Fire", "lit hot awesome flame"],
      ["✨", "Sparkles", "magic clean shiny new"],
      ["🌟", "Glowing star", "star shine awesome"],
      ["⭐", "Star", "star favorite rate"],
      ["💫", "Dizzy", "sparkle boom"],
      ["🏆", "Trophy", "win winner award first"],
      ["🥇", "First place medal", "gold win 1st"],
      ["🎯", "Direct hit", "target bullseye goal accurate"],
      ["💯", "Hundred points", "100 perfect agree"],
      ["🎈", "Balloon", "party birthday"],
      ["🎁", "Wrapped gift", "gift present"],
      ["🍾", "Bottle with popping cork", "champagne toast celebrate"],
      ["🥂", "Clinking glasses", "cheers toast"],
      ["🎂", "Birthday cake", "cake birthday"],
      ["🍕", "Pizza", "food lunch pizza"],
      ["☕", "Hot beverage", "coffee tea break morning"],
      ["🍵", "Teacup", "tea matcha"],
      ["🍩", "Doughnut", "donut snack"],
      ["🌮", "Taco", "taco food"],
      ["🍿", "Popcorn", "popcorn watch drama"],
      ["🎵", "Musical note", "music song"],
      ["🌈", "Rainbow", "pride color"],
    ],
  },
  {
    id: "work",
    label: "Work",
    icon: "💻",
    items: [
      ["💻", "Laptop", "code dev computer work"],
      ["🖥️", "Desktop computer", "screen monitor"],
      ["⌨️", "Keyboard", "type code"],
      ["🐛", "Bug", "bug defect issue fix"],
      ["🪲", "Beetle", "bug squash"],
      ["🔧", "Wrench", "fix tool config"],
      ["🔨", "Hammer", "build tool"],
      ["🛠️", "Hammer and wrench", "tools maintenance build"],
      ["⚙️", "Gear", "settings config ops"],
      ["🧪", "Test tube", "test experiment qa"],
      ["🔬", "Microscope", "inspect debug investigate"],
      ["📊", "Bar chart", "metrics data analytics"],
      ["📈", "Chart increasing", "growth upstonks metrics"],
      ["📉", "Chart decreasing", "drop down metrics"],
      ["📝", "Memo", "note doc write edit"],
      ["📋", "Clipboard", "checklist copy paste"],
      ["📌", "Pushpin", "pin important"],
      ["📎", "Paperclip", "attach file"],
      ["📁", "File folder", "folder directory"],
      ["📦", "Package", "ship bundle release npm"],
      ["🚢", "Ship", "ship release deploy"],
      ["⚓", "Anchor", "stable link"],
      ["🏗️", "Building construction", "wip build"],
      ["🚧", "Construction", "wip blocked caution"],
      ["📅", "Calendar", "schedule meeting date"],
      ["⏰", "Alarm clock", "time reminder deadline"],
      ["⏳", "Hourglass not done", "wait pending loading"],
      ["🔍", "Magnifying glass", "search find inspect"],
      ["💡", "Light bulb", "idea tip insight"],
      ["📣", "Megaphone", "announce broadcast news"],
    ],
  },
  {
    id: "symbols",
    label: "Symbols",
    icon: "✅",
    items: [
      ["✅", "Check mark button", "check done yes ok pass"],
      ["☑️", "Check box with check", "check done"],
      ["✔️", "Check mark", "check ok"],
      ["❌", "Cross mark", "no fail wrong cancel x"],
      ["🚫", "Prohibited", "block ban no"],
      ["⚠️", "Warning", "warn alert caution"],
      ["🚨", "Police car light", "incident urgent alarm alert"],
      ["🛑", "Stop sign", "stop halt blocker"],
      ["❓", "Question mark", "question help"],
      ["❗", "Exclamation mark", "important bang alert"],
      ["ℹ️", "Information", "info details"],
      ["🔴", "Red circle", "red fail live"],
      ["🟠", "Orange circle", "orange warn"],
      ["🟡", "Yellow circle", "yellow pending"],
      ["🟢", "Green circle", "green pass ok online"],
      ["🔵", "Blue circle", "blue info"],
      ["🟣", "Purple circle", "purple"],
      ["❤️", "Red heart", "heart love"],
      ["🧡", "Orange heart", "heart love"],
      ["💛", "Yellow heart", "heart love"],
      ["💚", "Green heart", "heart love"],
      ["💙", "Blue heart", "heart love"],
      ["💜", "Purple heart", "heart love"],
      ["🤍", "White heart", "heart love"],
      ["⚡", "High voltage", "fast zap lightning speed"],
      ["🔄", "Counterclockwise arrows", "refresh sync retry"],
      ["➕", "Plus", "add plus"],
      ["➖", "Minus", "remove minus"],
      ["🔒", "Locked", "lock secure private auth"],
      ["🔓", "Unlocked", "unlock open"],
    ],
  },
  {
    id: "objects",
    label: "Objects",
    icon: "🔑",
    items: [
      ["🔑", "Key", "key token secret auth"],
      ["🛡️", "Shield", "security protect safe"],
      ["📡", "Satellite antenna", "signal broadcast ws"],
      ["🌐", "Globe with meridians", "web global url network"],
      ["☁️", "Cloud", "cloud cloudflare deploy"],
      ["📧", "E-mail", "email mail message"],
      ["💬", "Speech balloon", "chat comment thread"],
      ["🔔", "Bell", "notify alert ping"],
      ["🔕", "Bell with slash", "mute quiet"],
      ["📷", "Camera", "photo image screenshot"],
      ["🎥", "Movie camera", "video call record"],
      ["🎙️", "Studio microphone", "audio mic podcast"],
      ["🎧", "Headphone", "huddle audio listen"],
      ["📚", "Books", "docs read guide"],
      ["🔖", "Bookmark", "save bookmark"],
      ["🏷️", "Label", "tag label"],
      ["🧭", "Compass", "navigate explore"],
      ["🗺️", "World map", "roadmap plan"],
      ["🧩", "Puzzle piece", "plugin integration"],
      ["🪄", "Magic wand", "magic auto"],
      ["🤖", "Robot", "agent bot ai"],
      ["👾", "Alien monster", "game retro"],
      ["🦄", "Unicorn", "magic rare"],
      ["🐙", "Octopus", "git deploy"],
      ["🐳", "Spouting whale", "docker container"],
    ],
  },
];

const ALL_EMOJIS: readonly EmojiTuple[] = EMOJI_CATEGORIES.flatMap((c) => c.items);
const EMOJI_CHAR_RE = /\p{Extended_Pictographic}/u;

export interface EmojiPickerPopoverProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelect: (emoji: string) => void;
  triggerAriaLabel: string;
  triggerTitle?: string;
  triggerClassName?: string;
  triggerChildren: ReactNode;
  align?: "start" | "center" | "end";
}

interface EmojiPickerContentProps {
  onSelect: (emoji: string) => void;
  onClose: () => void;
}

function EmojiPickerContent({ onSelect, onClose }: EmojiPickerContentProps) {
  const [query, setQuery] = useState("");
  const [activeCategory, setActiveCategory] = useState<EmojiCategoryId>("smileys");
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const trimmedQuery = query.trim();
  const hasRawEmoji = trimmedQuery.length > 0 && EMOJI_CHAR_RE.test(trimmedQuery);
  const customEmojiValue = useMemo(() => {
    if (!hasRawEmoji) return null;
    // Take first whitespace-delimited token (up to 64 chars) so users can paste any ZWJ/skin-tone sequence
    const token = trimmedQuery.split(/\s+/)[0] ?? trimmedQuery;
    return token.slice(0, 64);
  }, [hasRawEmoji, trimmedQuery]);

  const activeCategoryMeta = useMemo(
    () => EMOJI_CATEGORIES.find((c) => c.id === activeCategory) ?? EMOJI_CATEGORIES[0],
    [activeCategory],
  );

  const filteredItems = useMemo(() => {
    if (!trimmedQuery) {
      return activeCategoryMeta?.items ?? [];
    }
    const lower = trimmedQuery.toLowerCase();
    const seen = new Set<string>();
    const matches: EmojiTuple[] = [];
    for (const item of ALL_EMOJIS) {
      if (seen.has(item[0])) continue;
      if (
        item[0] === trimmedQuery ||
        item[1].toLowerCase().includes(lower) ||
        item[2].toLowerCase().includes(lower)
      ) {
        seen.add(item[0]);
        matches.push(item);
      }
    }
    return matches;
  }, [trimmedQuery, activeCategoryMeta]);

  function handleSearchKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      if (customEmojiValue) {
        onSelect(customEmojiValue);
        return;
      }
      const first = filteredItems[0];
      if (first) {
        onSelect(first[0]);
      }
    }
  }

  return (
    <div>
      {/* Top quick-reactions bar (preserves exact E2E toolbar & aria-label selectors) */}
      <div className="flex items-center justify-between gap-1 border-b border-border pb-1.5">
        <div role="toolbar" aria-label="Quick reactions" className="flex items-center gap-1">
          {QUICK_REACTIONS.map((emoji) => (
            <button
              key={emoji}
              type="button"
              aria-label={`React with ${emoji}`}
              title={`React with ${emoji}`}
              onClick={() => onSelect(emoji)}
              className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-base transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring"
            >
              {emoji}
            </button>
          ))}
        </div>
        <button
          type="button"
          aria-label="Close emoji picker"
          title="Close emoji picker"
          onClick={onClose}
          className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-9 sm:min-w-9"
        >
          <X className="size-4" aria-hidden="true" />
        </button>
      </div>

      {/* Search or paste any Unicode emoji */}
      <div className="relative mt-2">
        <Search
          className="pointer-events-none absolute start-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground"
          aria-hidden="true"
        />
        <input
          ref={searchInputRef}
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={handleSearchKeyDown}
          placeholder="Search or paste any emoji…"
          aria-label="Search or paste any emoji"
          className="min-h-11 w-full rounded-lg border border-input bg-background ps-8 pe-3 py-1.5 text-base text-foreground placeholder:text-muted-foreground focus:border-ring focus:outline-none md:min-h-9 md:text-sm"
        />
      </div>

      {/* One-click custom / pasted Unicode emoji action */}
      {customEmojiValue && (
        <button
          type="button"
          onClick={() => onSelect(customEmojiValue)}
          className="mt-2 flex min-h-11 w-full cursor-pointer items-center justify-between gap-2 rounded-lg border border-primary/30 bg-accent/60 px-3 py-1.5 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring"
        >
          <span className="truncate">React with {customEmojiValue}</span>
          <span className="text-lg leading-none" aria-hidden="true">
            {customEmojiValue}
          </span>
        </button>
      )}

      {/* Category tabs (shown when not actively filtering) */}
      {!trimmedQuery && (
        <div
          role="tablist"
          aria-label="Emoji categories"
          className="mt-2 flex items-center gap-0.5 overflow-x-auto border-b border-border pb-1.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
        >
          {EMOJI_CATEGORIES.map((cat) => {
            const selected = cat.id === activeCategory;
            return (
              <button
                key={cat.id}
                type="button"
                role="tab"
                aria-selected={selected}
                aria-label={cat.label}
                title={cat.label}
                onClick={() => setActiveCategory(cat.id)}
                className={cn(
                  "inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-md px-2 text-xs font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-8 sm:min-w-8",
                  selected
                    ? "bg-accent text-primary ring-1 ring-primary/25"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground",
                )}
              >
                <span aria-hidden="true" className="text-sm leading-none">
                  {cat.icon}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Emoji grid */}
      <div className="mt-1.5 max-h-48 overflow-y-auto overscroll-contain">
        {!trimmedQuery && activeCategoryMeta && (
          <p className="mb-1 px-1 text-[11px] font-medium text-muted-foreground">
            {activeCategoryMeta.label}
          </p>
        )}
        {filteredItems.length === 0 ? (
          <p className="px-2 py-4 text-center text-xs text-muted-foreground">
            {customEmojiValue
              ? "Click the button above or press Enter to react."
              : "No matching emojis. Paste any OS emoji directly above."}
          </p>
        ) : (
          <div className="grid grid-cols-6 gap-0.5 sm:grid-cols-7">
            {filteredItems.map(([emoji, name]) => (
              <button
                key={`${activeCategory}-${emoji}-${name}`}
                type="button"
                title={name}
                aria-label={`${name} ${emoji}`}
                onClick={() => onSelect(emoji)}
                className="inline-flex min-h-11 cursor-pointer items-center justify-center rounded-md text-lg leading-none transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-9"
              >
                {emoji}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

export function EmojiPickerPopover({
  open,
  onOpenChange,
  onSelect,
  triggerAriaLabel,
  triggerTitle,
  triggerClassName,
  triggerChildren,
  align = "start",
}: EmojiPickerPopoverProps) {
  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverTrigger
        aria-label={triggerAriaLabel}
        title={triggerTitle ?? triggerAriaLabel}
        className={triggerClassName}
      >
        {triggerChildren}
      </PopoverTrigger>
      <PopoverPortal>
        <PopoverPositioner
          side="bottom"
          align={align}
          sideOffset={6}
          collisionPadding={12}
          collisionAvoidance={{ side: "flip", align: "shift", fallbackAxisSide: "none" }}
        >
          <PopoverPopup className="w-[min(18rem,calc(100vw-1.5rem))] p-2 sm:w-80">
            <EmojiPickerContent onSelect={onSelect} onClose={() => onOpenChange(false)} />
          </PopoverPopup>
        </PopoverPositioner>
      </PopoverPortal>
    </Popover>
  );
}
