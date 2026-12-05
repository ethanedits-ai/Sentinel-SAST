import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowBigUp, Check, Hash, Pencil, Send, Terminal, Trash2, X } from 'lucide-react';
import { sanitizePlainText } from '../security/validation';
import type { MicroBoardCategory, MicroBoardPost } from '../types/sast';

const MICRO_BOARD_STORAGE_KEY = 'sentinel_micro_board';
const MICRO_BOARD_AUTHOR_KEY = 'sentinel_micro_board_author_id';
const SEED_AUTHOR_ID = 'seed-community';

const CATEGORIES: MicroBoardCategory[] = [
  '[Payload]',
  '[Recon]',
  '[Defend]',
  '[General]',
];

const INTEL_TAG_BY_CATEGORY: Record<
  MicroBoardCategory,
  MicroBoardPost['intelTag']
> = {
  '[Payload]': '[TARGET-INTEL]',
  '[Recon]': '[TARGET-INTEL]',
  '[Defend]': '[TIPS]',
  '[General]': '[ANON]',
};

const SEED_POSTS: MicroBoardPost[] = [
  {
    id: 'mb-seed-101',
    postNumber: 101,
    handle: 'Anonymous',
    category: '[Defend]',
    intelTag: '[TIPS]',
    message:
      'CSP baseline reminder: avoid unsafe-inline in script-src. Pair strict nonces with object-src none and frame-ancestors none to shut down XSS + clickjacking chains together.',
    timestamp: '2026-11-18 13:45:10 UTC',
    bumps: 4,
    authorId: SEED_AUTHOR_ID,
    upvotedByMe: false,
  },
  {
    id: 'mb-seed-102',
    postNumber: 102,
    handle: 'Hex_0x7A4F',
    category: '[Recon]',
    intelTag: '[TARGET-INTEL]',
    message:
      'When auditing Node/Express targets, check fallback env expressions like `process.env.WEBHOOK_SECRET || "dev-secret"`. Attackers target omitted env vars in staging containers to forge HMAC signatures.',
    timestamp: '2026-11-18 14:02:33 UTC',
    bumps: 7,
    authorId: SEED_AUTHOR_ID,
    upvotedByMe: false,
  },
  {
    id: 'mb-seed-103',
    postNumber: 103,
    handle: 'op_3E9C',
    category: '[Payload]',
    intelTag: '[TARGET-INTEL]',
    message:
      'Test vector note (defensive verification): confirm path.resolve(ROOT, input).startsWith(ROOT + path.sep) rejects mixed-slash `..%2f` inputs before calling fs.readFile().',
    timestamp: '2026-11-18 14:18:52 UTC',
    bumps: 3,
    authorId: SEED_AUTHOR_ID,
    upvotedByMe: false,
  },
];

function formatBoardTimestamp(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(
    date.getUTCDate()
  )} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(
    date.getUTCSeconds()
  )} UTC`;
}

function generateRandomHexHandle(): string {
  const bytes = new Uint8Array(2);
  if (typeof window !== 'undefined' && window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    bytes[0] = Math.floor(Math.random() * 256);
    bytes[1] = Math.floor(Math.random() * 256);
  }
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
    .join('');
  return `node_0x${hex}`;
}

function getOrCreateLocalAuthorId(): string {
  try {
    const existing = localStorage.getItem(MICRO_BOARD_AUTHOR_KEY);
    if (existing && existing.trim().length > 0) {
      return existing;
    }
    let generated = '';
    if (typeof window !== 'undefined' && window.crypto?.randomUUID) {
      generated = `local-${window.crypto.randomUUID()}`;
    } else {
      const bytes = new Uint8Array(8);
      if (typeof window !== 'undefined' && window.crypto?.getRandomValues) {
        window.crypto.getRandomValues(bytes);
      } else {
        for (let i = 0; i < bytes.length; i++) {
          bytes[i] = Math.floor(Math.random() * 256);
        }
      }
      generated = `local-${Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')}`;
    }
    localStorage.setItem(MICRO_BOARD_AUTHOR_KEY, generated);
    return generated;
  } catch {
    return 'local-session-author';
  }
}

function normalizePost(raw: unknown, localAuthorId: string, index: number): MicroBoardPost | null {
  if (!raw || typeof raw !== 'object') return null;
  const item = raw as Record<string, unknown>;
  if (typeof item.id !== 'string' || typeof item.message !== 'string') return null;

  const category: MicroBoardCategory = CATEGORIES.includes(item.category as MicroBoardCategory)
    ? (item.category as MicroBoardCategory)
    : '[General]';

  const parsedBumps = Number(item.bumps);
  const bumps = Number.isFinite(parsedBumps) && parsedBumps >= 0 ? Math.floor(parsedBumps) : 0;

  const parsedPostNumber = Number(item.postNumber);
  const postNumber =
    Number.isFinite(parsedPostNumber) && parsedPostNumber > 0
      ? Math.floor(parsedPostNumber)
      : 101 + index;

  const isSeed = item.id.startsWith('mb-seed-');
  const authorId =
    typeof item.authorId === 'string' && item.authorId.length > 0
      ? item.authorId
      : isSeed
      ? SEED_AUTHOR_ID
      : localAuthorId;

  return {
    id: item.id,
    postNumber,
    handle:
      typeof item.handle === 'string' && item.handle.trim().length > 0
        ? item.handle
        : 'Anonymous',
    category,
    intelTag:
      item.intelTag === '[ANON]' ||
      item.intelTag === '[TIPS]' ||
      item.intelTag === '[TARGET-INTEL]'
        ? item.intelTag
        : INTEL_TAG_BY_CATEGORY[category],
    message: item.message,
    timestamp:
      typeof item.timestamp === 'string' && item.timestamp.length > 0
        ? item.timestamp
        : formatBoardTimestamp(),
    bumps,
    authorId,
    upvotedByMe: Boolean(item.upvotedByMe),
    editedAt: typeof item.editedAt === 'string' ? item.editedAt : undefined,
  };
}

function loadBoardPosts(localAuthorId: string): MicroBoardPost[] {
  try {
    const raw = localStorage.getItem(MICRO_BOARD_STORAGE_KEY);
    if (raw === null) {
      localStorage.setItem(MICRO_BOARD_STORAGE_KEY, JSON.stringify(SEED_POSTS));
      return SEED_POSTS;
    }
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      const normalized = parsed
        .map((item, idx) => normalizePost(item, localAuthorId, idx))
        .filter((post): post is MicroBoardPost => post !== null);
      return normalized;
    }
  } catch {
    // Fallback cleanly if storage is unavailable
  }
  return SEED_POSTS;
}

export function MicroBoardView() {
  const [localAuthorId] = useState<string>(getOrCreateLocalAuthorId);
  const [posts, setPosts] = useState<MicroBoardPost[]>(() => loadBoardPosts(localAuthorId));
  const [handle, setHandle] = useState<string>('Anonymous');
  const [category, setCategory] = useState<MicroBoardCategory>('[Defend]');
  const [message, setMessage] = useState<string>('');
  const [filterCategory, setFilterCategory] = useState<'ALL' | MicroBoardCategory>('ALL');
  const [sortBy, setSortBy] = useState<'latest' | 'top'>('latest');

  const [editingPostId, setEditingPostId] = useState<string | null>(null);
  const [editingText, setEditingText] = useState<string>('');

  const persistPosts = useCallback((nextPosts: MicroBoardPost[]) => {
    try {
      localStorage.setItem(MICRO_BOARD_STORAGE_KEY, JSON.stringify(nextPosts));
    } catch {
      // Ignore quota errors
    }
  }, []);

  const updatePosts = useCallback(
    (updater: (prev: MicroBoardPost[]) => MicroBoardPost[]) => {
      setPosts((prev) => {
        const next = updater(prev);
        persistPosts(next);
        return next;
      });
    },
    [persistPosts]
  );

  useEffect(() => {
    persistPosts(posts);
  }, [posts, persistPosts]);

  const visiblePosts = useMemo(() => {
    const filtered =
      filterCategory === 'ALL'
        ? posts
        : posts.filter((p) => p.category === filterCategory);
    if (sortBy === 'top') {
      return [...filtered].sort((a, b) => {
        const diff = (Number(b.bumps) || 0) - (Number(a.bumps) || 0);
        if (diff !== 0) return diff;
        return b.postNumber - a.postNumber;
      });
    }
    return filtered;
  }, [posts, filterCategory, sortBy]);

  const handleSubmitPost = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedMessage = sanitizePlainText(message, 1200, true).trim();
    if (!cleanedMessage) return;

    const cleanedHandle = sanitizePlainText(handle, 40).trim() || 'Anonymous';
    const nextNumber =
      posts.reduce((max, p) => Math.max(max, p.postNumber || 100), 100) + 1;

    const newPost: MicroBoardPost = {
      id: `mb-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      postNumber: nextNumber,
      handle: cleanedHandle,
      category,
      intelTag: INTEL_TAG_BY_CATEGORY[category],
      message: cleanedMessage,
      timestamp: formatBoardTimestamp(),
      bumps: 0,
      authorId: localAuthorId,
      upvotedByMe: false,
    };

    updatePosts((prev) => [newPost, ...prev]);
    setMessage('');
  };

  const handleToggleUpvote = (postId: string) => {
    updatePosts((prev) =>
      prev.map((post) => {
        if (post.id !== postId) return post;
        const currentCount = Number.isFinite(Number(post.bumps))
          ? Math.max(0, Math.floor(Number(post.bumps)))
          : 0;
        const wasUpvoted = Boolean(post.upvotedByMe);
        return {
          ...post,
          upvotedByMe: !wasUpvoted,
          bumps: wasUpvoted ? Math.max(0, currentCount - 1) : currentCount + 1,
        };
      })
    );
  };

  const handleStartEdit = (post: MicroBoardPost) => {
    if (post.authorId !== localAuthorId) return;
    setEditingPostId(post.id);
    setEditingText(post.message);
  };

  const handleCancelEdit = () => {
    setEditingPostId(null);
    setEditingText('');
  };

  const handleSaveEdit = (postId: string) => {
    const cleaned = sanitizePlainText(editingText, 1200, true).trim();
    if (!cleaned) return;

    updatePosts((prev) =>
      prev.map((post) => {
        if (post.id !== postId || post.authorId !== localAuthorId) return post;
        if (post.message === cleaned) return post;
        return {
          ...post,
          message: cleaned,
          editedAt: formatBoardTimestamp(),
        };
      })
    );
    setEditingPostId(null);
    setEditingText('');
  };

  const handleDeletePost = (postId: string) => {
    if (editingPostId === postId) {
      setEditingPostId(null);
      setEditingText('');
    }
    updatePosts((prev) => prev.filter((post) => post.id !== postId));
  };

  return (
    <div className="flex-1 min-h-0 tab-scroll-container bg-transparent p-4 sm:p-6 lg:p-8 max-w-full">
      <div className="max-w-5xl mx-auto space-y-6 min-w-0 w-full pb-8 font-mono">
        {/* Retro BBS Header */}
        <header className="bg-white/90 dark:bg-slate-950/85 border border-slate-300 dark:border-emerald-900/70 rounded-md p-4 sm:p-5 flex flex-wrap items-center justify-between gap-3 max-w-full">
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <Terminal
                className="w-4 h-4 shrink-0 text-emerald-700 dark:text-emerald-400"
                aria-hidden="true"
              />
              <h1 className="font-hacker text-base sm:text-lg font-bold text-slate-900 dark:text-emerald-400 dark:drop-shadow-[0_0_6px_rgba(16,185,129,0.4)]">
                Intel Micro-Board
              </h1>
              <span className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-400 dark:drop-shadow-[0_0_6px_rgba(16,185,129,0.45)]">
                [ANON]
              </span>
              <span className="text-[11px] font-semibold text-amber-700 dark:text-amber-400">
                [TIPS]
              </span>
              <span className="text-[11px] font-semibold text-cyan-700 dark:text-cyan-400">
                [TARGET-INTEL]
              </span>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Local anonymous bulletin stream for defensive research notes, payload verification
              tips, and target recon intel. Persisted locally in your browser.
            </p>
          </div>

          <div className="text-xs text-slate-500 dark:text-emerald-400/80 tabular-nums shrink-0">
            {posts.length} {posts.length === 1 ? 'thread' : 'threads'} logged
          </div>
        </header>

        {/* Retro Posting Terminal Form */}
        <section className="bg-white/90 dark:bg-slate-950/85 border border-slate-300 dark:border-emerald-900/70 rounded-md p-4 sm:p-5 max-w-full">
          <form onSubmit={handleSubmitPost} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
              {/* Tripcode / Handle */}
              <div className="sm:col-span-7 space-y-1.5 min-w-0">
                <label
                  htmlFor="mb-handle-input"
                  className="block text-xs font-semibold text-slate-700 dark:text-emerald-300"
                >
                  Tripcode / Handle
                </label>
                <div className="flex items-center gap-2">
                  <input
                    id="mb-handle-input"
                    type="text"
                    value={handle}
                    onChange={(e) => setHandle(e.target.value)}
                    placeholder="Anonymous"
                    maxLength={40}
                    className="flex-1 min-w-0 px-3 py-2 text-base font-mono bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-emerald-900/80 rounded-md text-slate-900 dark:text-emerald-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                  />
                  <button
                    type="button"
                    onClick={() => setHandle(generateRandomHexHandle())}
                    title="Generate random hex tripcode handle"
                    className="inline-flex items-center gap-1 px-2.5 py-2 text-xs font-medium border border-slate-300 dark:border-emerald-900/80 bg-slate-100 dark:bg-slate-900 text-slate-700 dark:text-emerald-300 hover:bg-slate-200 dark:hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer touch-manipulation"
                  >
                    <Hash className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Hex ID</span>
                  </button>
                </div>
              </div>

              {/* Category Tag Selector */}
              <div className="sm:col-span-5 space-y-1.5 min-w-0">
                <label
                  htmlFor="mb-category-select"
                  className="block text-xs font-semibold text-slate-700 dark:text-emerald-300"
                >
                  Channel Tag
                </label>
                <select
                  id="mb-category-select"
                  value={category}
                  onChange={(e) => setCategory(e.target.value as MicroBoardCategory)}
                  className="w-full px-3 py-2 text-base font-mono bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-emerald-900/80 rounded-md text-slate-900 dark:text-emerald-200 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                >
                  {CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Message Input */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-xs">
                <label
                  htmlFor="mb-message-textarea"
                  className="font-semibold text-slate-700 dark:text-emerald-300"
                >
                  Dispatch Note / Intel
                </label>
                <span className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {message.length} / 1200
                </span>
              </div>
              <textarea
                id="mb-message-textarea"
                rows={3}
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                maxLength={1200}
                placeholder="Write a security finding note, hardening tip, or verification check..."
                className="w-full p-3 text-base leading-6 font-mono bg-slate-50 dark:bg-slate-900 border border-slate-300 dark:border-emerald-900/80 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Stored cleanly in <code className="text-emerald-700 dark:text-emerald-400">localStorage</code> (`sentinel_micro_board`)
              </span>

              <button
                type="submit"
                disabled={!message.trim()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-600 disabled:opacity-40 disabled:cursor-not-allowed rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer touch-manipulation"
              >
                <Send className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Post to Micro-Board</span>
              </button>
            </div>
          </form>
        </section>

        {/* Channel Filter & Sort Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-white/85 dark:bg-slate-950/85 border border-slate-200 dark:border-emerald-900/70 rounded-md max-w-full">
            {(['ALL', ...CATEGORIES] as const).map((tab) => {
              const active = filterCategory === tab;
              return (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilterCategory(tab)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer touch-manipulation ${
                    active
                      ? 'bg-slate-900 text-emerald-300 dark:bg-emerald-950 dark:text-emerald-300 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-emerald-300'
                  }`}
                >
                  {tab === 'ALL' ? `All (${posts.length})` : tab}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-1 p-1 bg-white/85 dark:bg-slate-950/85 border border-slate-200 dark:border-emerald-900/70 rounded-md shrink-0">
            <button
              type="button"
              onClick={() => setSortBy('latest')}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer touch-manipulation ${
                sortBy === 'latest'
                  ? 'bg-slate-900 text-emerald-300 dark:bg-emerald-950 dark:text-emerald-300'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-emerald-300'
              }`}
            >
              Latest
            </button>
            <button
              type="button"
              onClick={() => setSortBy('top')}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer touch-manipulation ${
                sortBy === 'top'
                  ? 'bg-slate-900 text-emerald-300 dark:bg-emerald-950 dark:text-emerald-300'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-emerald-300'
              }`}
            >
              Top Upvoted
            </button>
          </div>
        </div>

        {/* Bulletin Stream Feed */}
        <section aria-label="Posted micro-board notes" className="space-y-3 max-w-full">
          {visiblePosts.length === 0 ? (
            <div className="bg-white/90 dark:bg-slate-950/85 border border-slate-300 dark:border-emerald-900/70 rounded-md p-8 text-center text-xs text-slate-500 dark:text-slate-400">
              No dispatches in this channel yet. Post a note above to initialize the feed.
            </div>
          ) : (
            visiblePosts.map((post) => {
              const isOwnPost = post.authorId === localAuthorId;
              const isEditing = editingPostId === post.id;
              const isUpvoted = Boolean(post.upvotedByMe);
              const upvoteCount = Number.isFinite(Number(post.bumps))
                ? Math.max(0, Math.floor(Number(post.bumps)))
                : 0;

              return (
                <article
                  key={post.id}
                  className="bg-white/90 dark:bg-slate-950/85 border border-slate-300 dark:border-emerald-900/70 rounded-md p-4 space-y-2.5 max-w-full min-w-0"
                >
                  {/* Retro Metadata Header Line */}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-emerald-950/80 pb-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="font-semibold text-slate-500 dark:text-slate-400 tabular-nums">
                        &gt;&gt; #{String(post.postNumber).padStart(4, '0')}
                      </span>
                      <span className="font-semibold text-slate-900 dark:text-emerald-300">
                        {post.handle}
                      </span>
                      {isOwnPost && (
                        <span className="text-[10px] font-bold tracking-wide text-emerald-700 dark:text-emerald-400">
                          [YOU]
                        </span>
                      )}
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                        ·
                      </span>
                      <span
                        className={
                          post.category === '[Payload]'
                            ? 'font-semibold text-red-700 dark:text-red-400'
                            : post.category === '[Recon]'
                            ? 'font-semibold text-cyan-700 dark:text-cyan-400'
                            : post.category === '[Defend]'
                            ? 'font-semibold text-emerald-700 dark:text-emerald-400 dark:drop-shadow-[0_0_5px_rgba(16,185,129,0.4)]'
                            : 'font-semibold text-slate-700 dark:text-slate-300'
                        }
                      >
                        {post.category}
                      </span>
                      <span className="text-[11px] font-medium text-emerald-700/80 dark:text-emerald-400/80">
                        {post.intelTag}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
                      <span>{post.timestamp}</span>
                      {post.editedAt && (
                        <span className="text-emerald-700 dark:text-emerald-400/90">
                          (edited · {post.editedAt})
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Message Body or Inline Edit Mode (own posts only) */}
                  {isEditing && isOwnPost ? (
                    <div className="space-y-2 pt-1">
                      <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                        <label
                          htmlFor={`edit-post-${post.id}`}
                          className="font-semibold text-emerald-700 dark:text-emerald-300"
                        >
                          Edit your message
                        </label>
                        <span className="tabular-nums">{editingText.length} / 1200</span>
                      </div>
                      <textarea
                        id={`edit-post-${post.id}`}
                        rows={3}
                        value={editingText}
                        onChange={(e) => setEditingText(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Escape') {
                            e.preventDefault();
                            handleCancelEdit();
                          } else if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                            e.preventDefault();
                            handleSaveEdit(post.id);
                          }
                        }}
                        maxLength={1200}
                        className="w-full p-2.5 text-base leading-6 font-mono bg-slate-50 dark:bg-slate-900 border border-emerald-500/70 dark:border-emerald-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                      />
                      <div className="flex flex-wrap items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={handleCancelEdit}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors cursor-pointer touch-manipulation"
                        >
                          <X className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Cancel</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleSaveEdit(post.id)}
                          disabled={!editingText.trim()}
                          className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold text-white bg-emerald-700 hover:bg-emerald-600 disabled:opacity-40 disabled:cursor-not-allowed rounded transition-colors cursor-pointer touch-manipulation"
                        >
                          <Check className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Save Edit</span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <p className="text-xs sm:text-sm text-slate-800 dark:text-slate-200 leading-relaxed whitespace-pre-wrap break-words">
                      {post.message}
                    </p>
                  )}

                  {/* Actions Row: Upvote + Edit message (own posts only) & Delete */}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleToggleUpvote(post.id)}
                        aria-pressed={isUpvoted}
                        aria-label={
                          isUpvoted
                            ? `Remove upvote from post #${post.postNumber} (${upvoteCount} upvotes)`
                            : `Upvote post #${post.postNumber} (${upvoteCount} upvotes)`
                        }
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border rounded transition-colors tabular-nums cursor-pointer touch-manipulation select-none ${
                          isUpvoted
                            ? 'border-emerald-600 bg-emerald-600/15 text-emerald-800 dark:border-emerald-500 dark:bg-emerald-500/20 dark:text-emerald-300'
                            : 'border-slate-300 dark:border-emerald-900/80 bg-slate-50 dark:bg-slate-900 text-slate-700 dark:text-emerald-300 hover:bg-emerald-50 dark:hover:bg-emerald-950/60'
                        }`}
                      >
                        <ArrowBigUp
                          className={`w-4 h-4 ${
                            isUpvoted
                              ? 'fill-current text-emerald-700 dark:text-emerald-300'
                              : 'text-emerald-600 dark:text-emerald-400'
                          }`}
                          aria-hidden="true"
                        />
                        <span>
                          {isUpvoted ? 'Upvoted' : 'Upvote'} ({upvoteCount})
                        </span>
                      </button>

                      {isOwnPost && !isEditing && (
                        <button
                          type="button"
                          onClick={() => handleStartEdit(post)}
                          aria-label={`Edit message for post #${post.postNumber}`}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-300 dark:border-emerald-900/80 bg-slate-50 dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:text-emerald-700 dark:hover:text-emerald-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded transition-colors cursor-pointer touch-manipulation"
                        >
                          <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Edit message</span>
                        </button>
                      )}
                    </div>

                    <button
                      type="button"
                      onClick={() => handleDeletePost(post.id)}
                      aria-label={`Delete post #${post.postNumber}`}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-500 hover:text-red-700 dark:text-slate-400 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded transition-colors cursor-pointer touch-manipulation"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Delete</span>
                    </button>
                  </div>
                </article>
              );
            })
          )}
        </section>
      </div>
    </div>
  );
}
