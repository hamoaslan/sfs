#!/usr/bin/python3
import tkinter as tk
from tkinter import messagebox

class Textbox(tk.Frame):
    def __init__(self, root):
        self.root = root
        self.root.geometry("800x600")
        self.root.title("Text Editor")
        
        self.result = None
        
        self.textbox = tk.Text(root, bg="grey", fg="black", insertbackground="white", undo=True)
        self.textbox.pack(fill=tk.BOTH, expand=True)
        self.root.protocol("WM_DELETE_WINDOW", self.close_editor)

    def insert_text(self, text):
        self.textbox.delete("1.0", tk.END)
        self.textbox.insert("1.0", text)
    
    def get_result(self):
        return self.result

    def close_editor(self):
        antwort = messagebox.askyesno("Bestätigung", "Möchten Sie das Fenster wirklich schließen?")
        if antwort:
            print("Fenster wird geschlossen und Datei wird gespeichert.")
            self.result = self.textbox.get("1.0", tk.END).strip()
            self.root.destroy()
        else:
            print("Schließen abgebrochen.")

    


def start_editor(file_text):
    root = tk.Tk()
    editor = Textbox(root)
    editor.insert_text(file_text)
    root.mainloop()

    result = editor.get_result()
    
    if file_text == result:
        return False
    else:
        return result
    
    #return result

if __name__ == '__main__':
    a = start_editor("AOIUSHDPIUASHGPIBUDOSAIJoijdhpahsgdojih891ß0937dh2ubnd91unß3987n19ßuhnwpiojn")
    print(a)


