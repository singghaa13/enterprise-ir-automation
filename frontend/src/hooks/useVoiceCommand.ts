"use client";

import { useState, useEffect, useCallback, useRef, useSyncExternalStore } from 'react';

// SpeechRecognition is not in the standard TS DOM lib, so the parts used here are declared.
interface RecognitionResultEvent {
  resultIndex: number;
  results: ArrayLike<ArrayLike<{ transcript: string }> & { isFinal: boolean }>;
}
interface Recognition {
  continuous: boolean;
  interimResults: boolean;
  onresult: ((e: RecognitionResultEvent) => void) | null;
  onerror: ((e: { error: string }) => void) | null;
  onend: (() => void) | null;
  start(): void;
  stop(): void;
  abort(): void;
}
type RecognitionCtor = new () => Recognition;

const getSpeechRecognition = (): RecognitionCtor | undefined => {
  if (typeof window === 'undefined') return undefined;
  const w = window as unknown as { SpeechRecognition?: RecognitionCtor; webkitSpeechRecognition?: RecognitionCtor };
  return w.SpeechRecognition || w.webkitSpeechRecognition;
};

const noopSubscribe = () => () => {};

// Common ways speech recognition hears "EIRA".
const WAKE_WORDS = ['eira', 'ira', 'era', 'aira', 'ayra', 'iyra'];

// Ignore further matches for this long after a command fires.
const COMMAND_COOLDOWN_MS = 5000;

interface UseVoiceCommandProps {
  onCommand: (command: string) => void;
  targetCommand: string; // e.g. "eira scan the system"
}

const normalize = (text: string) =>
  text.toLowerCase().replace(/[.,\/#!$?%\^&\*;:{}=\-_`~()"']/g, ' ').replace(/\s+/g, ' ').trim();

// Builds a matcher that requires the wake word directly before the command phrase,
// so a sentence like "don't scan the system yet" does not trigger it.
function buildMatcher(targetCommand: string): RegExp {
  const words = normalize(targetCommand).split(' ');
  const phrase = WAKE_WORDS.includes(words[0]) ? words.slice(1) : words;
  const wake = WAKE_WORDS.join('|');
  return new RegExp(`(^|\\s)(${wake})\\s+${phrase.join('\\s+')}(\\s|$)`);
}

export function useVoiceCommand({ onCommand, targetCommand }: UseVoiceCommandProps) {
  const [isListening, setIsListening] = useState(false);
  const [transcript, setTranscript] = useState('');
  // false during server render, real value on the client
  const isSupported = useSyncExternalStore(noopSubscribe, () => !!getSpeechRecognition(), () => false);

  const recognitionRef = useRef<Recognition | null>(null);
  // Refs let the recognizer's handlers read current values without recreating it.
  const listeningRef = useRef(false);
  const onCommandRef = useRef(onCommand);
  const matcherRef = useRef(buildMatcher(targetCommand));
  const targetRef = useRef(targetCommand);
  const lastFiredRef = useRef(0);

  useEffect(() => {
    onCommandRef.current = onCommand;
  }, [onCommand]);

  useEffect(() => {
    targetRef.current = targetCommand;
    matcherRef.current = buildMatcher(targetCommand);
  }, [targetCommand]);

  // Create the recognizer once for the component's lifetime.
  useEffect(() => {
    const SpeechRecognition = getSpeechRecognition();
    if (!SpeechRecognition) return;

    const recognition = new SpeechRecognition();
    recognition.continuous = true;
    recognition.interimResults = true;
    recognitionRef.current = recognition;

    recognition.onresult = (event) => {
      let display = '';
      for (let i = event.resultIndex; i < event.results.length; i++) {
        const result = event.results[i];
        const text = normalize(result[0].transcript);
        display += (display ? ' ' : '') + text;

        // Only act on final results: interim results repeat the same utterance
        // several times and would fire the command more than once.
        if (!result.isFinal || !matcherRef.current.test(text)) continue;

        const now = Date.now();
        if (now - lastFiredRef.current < COMMAND_COOLDOWN_MS) continue;
        lastFiredRef.current = now;

        onCommandRef.current(targetRef.current);
        speakReply("Affirmative. Global scan protocol initiated across all nodes.");
        display = '';
      }
      setTranscript(display);
    };

    recognition.onerror = (event) => {
      if (event.error !== 'aborted' && event.error !== 'no-speech') {
        console.error("Speech recognition error:", event.error);
      }
      if (event.error === 'not-allowed' || event.error === 'service-not-allowed' || event.error === 'audio-capture') {
        listeningRef.current = false;
        setIsListening(false);
      }
    };

    recognition.onend = () => {
      // The browser ends recognition after silence; restart while the user still wants it on.
      if (listeningRef.current) {
        try {
          recognition.start();
        } catch {
          // Already started.
        }
      } else {
        setTranscript('');
      }
    };

    return () => {
      listeningRef.current = false;
      recognition.onresult = null;
      recognition.onerror = null;
      recognition.onend = null;
      try {
        recognition.abort();
      } catch {}
      recognitionRef.current = null;
    };
  }, []);

  const toggleListening = useCallback(() => {
    const recognition = recognitionRef.current;
    if (!recognition) return;

    if (listeningRef.current) {
      listeningRef.current = false;
      setIsListening(false);
      recognition.stop();
    } else {
      try {
        listeningRef.current = true;
        recognition.start();
        setIsListening(true);
      } catch (e) {
        listeningRef.current = false;
        console.error("Could not start recognition", e);
      }
    }
  }, []);

  return {
    isListening,
    isSupported,
    transcript,
    toggleListening,
  };
}

function speakReply(text: string) {
  if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;
  const utterance = new SpeechSynthesisUtterance(text);
  const voices = window.speechSynthesis.getVoices();
  const preferredVoice = voices.find(v => v.name.includes("Google UK English Female") || v.name.includes("Zira"));
  if (preferredVoice) utterance.voice = preferredVoice;
  utterance.pitch = 0.9;
  utterance.rate = 1.0;
  window.speechSynthesis.speak(utterance);
}
