import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { Check, Copy, X } from 'lucide-react';
import { InviteItem } from '../api';

interface Props {
  invite: InviteItem | null;
  publicURL: string;
  onClose: () => void;
}

export function QRCodeModal({ invite, publicURL, onClose }: Props) {
  const [dataUrl, setDataUrl] = useState('');
  const [copied, setCopied] = useState('');

  const serverUrl = publicURL || window.location.origin;
  const payload = invite
    ? JSON.stringify({ server: serverUrl, code: invite.code })
    : '';
  const cliCmd = invite
    ? `peergate join --server ${serverUrl} --code ${invite.code}`
    : '';

  useEffect(() => {
    if (!payload) return;
    QRCode.toDataURL(payload, { width: 240, margin: 2 }).then(setDataUrl).catch(() => {});
  }, [payload]);

  if (!invite) return null;

  const copy = (label: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopied(label);
    setTimeout(() => setCopied(''), 1800);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4 backdrop-blur-xs" onClick={onClose}>
      <div
        className="w-full max-w-md rounded-xl border border-border bg-card p-6 shadow-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-base font-semibold">设备入网邀请码</h3>
            <p className="text-xs text-muted-foreground mt-0.5">
              Android 端直接扫码入网，桌面端 / CLI 粘贴邀请码或命令即可
            </p>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-muted-foreground hover:bg-muted">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex flex-col items-center rounded-lg border border-border bg-muted/40 p-4">
          {dataUrl ? (
            <img src={dataUrl} alt="PeerGate Invite QR" className="h-52 w-52 rounded-lg bg-white p-2" />
          ) : (
            <div className="h-52 w-52 animate-pulse rounded-lg bg-muted" />
          )}
          <div className="mt-3 flex items-center gap-2">
            <span className="font-mono text-lg font-semibold tracking-wider">{invite.code}</span>
            <button
              onClick={() => copy('code', invite.code)}
              className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1 text-xs hover:bg-muted"
            >
              {copied === 'code' ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
              复制
            </button>
          </div>
          <div className="mt-1 text-xs text-muted-foreground">
            分组：{invite.group_name || '未指定'} · 角色：{invite.role} · 剩余次数：{invite.max_uses - invite.used_count}
          </div>
        </div>

        <div className="mt-4">
          <div className="text-xs font-medium text-muted-foreground mb-1.5">CLI 一键入网命令</div>
          <div className="flex items-center gap-2 rounded-lg border border-border bg-muted/50 px-3 py-2">
            <code className="flex-1 truncate font-mono text-xs">{cliCmd}</code>
            <button
              onClick={() => copy('cli', cliCmd)}
              className="shrink-0 rounded-md border border-border bg-card px-2 py-1 text-xs hover:bg-muted"
            >
              {copied === 'cli' ? '已复制' : '复制'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
