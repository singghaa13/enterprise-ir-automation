"use client";

import { useState, useEffect, useCallback, useRef } from 'react';

// Using Any for TypeScript errors since SpeechRecognition might not be fully typed in the standard library
const SpeechRecognition = typeof window !== 'undefined' && ((window as any).SpeechRecognition || (window as any).webkitSpeechRecognition);

interface UseVoiceCommandProps {
  onCommand: (command: string) => void;
  targetCommand: string; // e.g. "eira scan the system"
}

export function useVoiceCommand({ onCommand, targetCommand }: UseVoiceCommandProps) {
  const [isListening, setIsListening] = useState(false);
  const [transcript, setTranscript] = useState('');
  const [isSupported, setIsSupported] = useState(false);
  
  const recognitionRef = useRef<any>(null);

  useEffect(() => {
    if (typeof window !== 'undefined' && SpeechRecognition) {
      setIsSupported(true);
      recognitionRef.current = new SpeechRecognition();
      recognitionRef.current.continuous = true;
      recognitionRef.current.interimResults = true;
      
      recognitionRef.current.onresult = (event: any) => {
        let currentTranscript = '';
        for (let i = event.resultIndex; i < event.results.length; i++) {
          currentTranscript += event.results[i][0].transcript;
        }
        
        // Strip punctuation
        const cleanTranscript = currentTranscript.toLowerCase().replace(/[.,\/#!$?%\^&\*;:{}=\-_`~()]/g,"").trim();
        setTranscript(cleanTranscript);
        
        // Handle common variations of "EIRA" as herd by speech recognition
        const isMatch = cleanTranscript.includes(targetCommand.toLowerCase()) || 
                        cleanTranscript.includes("ira scan the system") || 
                        cleanTranscript.includes("era scan the system") ||
                        cleanTranscript.includes("scan the system");
                        
        if (isMatch) {
          onCommand(targetCommand);
          
          // EIRA Voice Reply via Text-to-Speech
          if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
            const utterance = new SpeechSynthesisUtterance("Affirmative. Global scan protocol initiated across all nodes.");
            
            // Try to find a synthetic/robotic or female voice
            const voices = window.speechSynthesis.getVoices();
            const preferredVoice = voices.find(v => v.name.includes("Google UK English Female") || v.name.includes("Zira"));
            if (preferredVoice) {
                utterance.voice = preferredVoice;
            }
            
            utterance.pitch = 0.9;
            utterance.rate = 1.0;
            window.speechSynthesis.speak(utterance);
          }
          
          // Optional: clear transcript to avoid repeated triggers in the same continuous session
          setTranscript('');
        }
      };

      recognitionRef.current.onerror = (event: any) => {
        if (event.error !== 'aborted') {
          console.error("Speech recognition error:", event.error);
        }
        if (event.error === 'not-allowed') {
          setIsListening(false);
        }
      };

      recognitionRef.current.onend = () => {
        // Automatically restart if it was intentionally listening but stopped (e.g., silence pause)
        if (isListening && recognitionRef.current) {
            try {
                recognitionRef.current.start();
            } catch (e) {
                // Ignore if it's already started
            }
        }
      };
      
      return () => {
        if (recognitionRef.current) {
          try {
            recognitionRef.current.stop();
          } catch (e) {}
        }
      };
    }
  }, [onCommand, targetCommand, isListening]);

  const toggleListening = useCallback(() => {
    if (!isSupported || !recognitionRef.current) return;
    
    if (isListening) {
      recognitionRef.current.stop();
      setIsListening(false);
    } else {
      try {
        recognitionRef.current.start();
        setIsListening(true);
      } catch (e) {
        console.error("Could not start recognition", e);
      }
    }
  }, [isListening, isSupported]);

  return {
    isListening,
    isSupported,
    transcript,
    toggleListening,
  };
}
