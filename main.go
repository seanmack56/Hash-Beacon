package main

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"github.com/ncruces/zenity"
)

//file types that workers will go for.
var TargetExtensions = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true,
	".mp4": true, ".avi": true, ".mkv": true,
	".mov":true, ".WebM": true, ".WebP":true,
	".svg": true, ".gif": true, ".HEIC": true,
	".HEIF": true,
}

//struct to store hashing job results
type Result struct {
	Path string
	Hash string
	Err  error
}

func main() {
	startTime := time.Now()
	//identify hash file location if included as a flag
	hashFilePtr := flag.String("hashes", "", "Path to the text file containing known MD5 hashes")
	flag.Parse()
	hashFilePath := *hashFilePtr

	//use file explorer if hash file was not included with flag
	if hashFilePath == "" {
		fmt.Println("[*] Waiting for file selection...")
		//open given OS file explorer.
		file, err := zenity.SelectFile(
			zenity.Title("Select the Hash List File"),
			zenity.FileFilter{
				Name:     "Text Files",
				Patterns: []string{"*.txt", "*.csv"}, //onlytext and csv files
			},
		)
		if err != nil {
			//handle user clicking cancel
			if err == zenity.ErrCanceled {
				fmt.Println("[-] Scan canceled by user. Press Enter to exit.")
			} else {
				fmt.Printf("[!] Error selecting file: %v\nPress Enter to exit.\n", err)
			}
			bufio.NewReader(os.Stdin).ReadBytes('\n')
			return
		}
		hashFilePath = file
	}

	//check that hash file exists
	if _, err := os.Stat(hashFilePath); os.IsNotExist(err) {
		fmt.Printf("[!] Error: The file '%s' does not exist. Press Enter to exit.\n", hashFilePath)
		bufio.NewReader(os.Stdin).ReadBytes('\n')
		return
	}

	//load hash list into memory
	knownHashes := loadKnownHashes(hashFilePath)
	if len(knownHashes) == 0 {
		fmt.Println("[!] Error: No valid hashes loaded. Press Enter to exit.")
		bufio.NewReader(os.Stdin).ReadBytes('\n')
		return
	}
	fmt.Printf("[*] Loaded %d hashes from %s.\n", len(knownHashes), hashFilePath)

	//define channels
	jobs := make(chan string, 1000)
	results := make(chan Result, 1000)
	//start workers
	numWorkers := runtime.NumCPU()
	var wg sync.WaitGroup

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go worker(jobs, results, &wg)
	}

	//start matcher goroutine
	reportFile, err := os.Create("scan_report.txt")
	if err != nil {
		fmt.Printf("[!] Could not create report file: %v\n", err)
		return
	}
	defer reportFile.Close()
	matcherDone := make(chan bool)

	//these will track live stats
	var matchCount uint64
	var filesScanned uint64

	go func() {
		//200ms timer for updates
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case res, ok := <-results:
				if !ok {
					//results closed, scan finished
					//final clear of progress line
					fmt.Printf("\r%-80s\r", "")
					matcherDone <- true
					return
				}
				filesScanned++
				if res.Err != nil {
					continue
				}
				//check mem. map for a hit
				if knownHashes[res.Hash] {
					matchCount++
					msg := fmt.Sprintf("[MATCH IDENTIFIED] %s -> %s\n", res.Hash, res.Path)

					//clear the current live progress line
					fmt.Printf("\r%-80s\r", "")
					//print match to screen
					fmt.Print(msg)
					//write match to report
					reportFile.WriteString(msg)
				}
			case <-ticker.C:
				//redoes the live stats every 200ms
				fmt.Printf("\r[*] Scanning... Files Processed: %d | Matches Found: %d", filesScanned, matchCount)
			}
		}
	}
	
	//start the directory crawler
	targetDirs := getRootDirectories()
	fmt.Printf("[*] Starting scan on roots: %v using %d workers...\n", targetDirs, numWorkers)
	for _, dir := range targetDirs {
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			//handle permission errors
			if err != nil {
				if os.IsPermission(err) {
					if info != nil && info.IsDir() {
						return filepath.SkipDir //skip if folder is locked
					}
					return nil //skip if file is lockerd
				}
				return nil
			}
			//skip thse directories to avoid access errors
			if info.IsDir() {
				return nil
			}
			//check file extension
			ext := strings.ToLower(filepath.Ext(path))
			if TargetExtensions[ext] {
				jobs <- path //worker sent to queue
			}
			return nil
		})
		if err != nil {
			fmt.Printf("[!] Crawler error on drive %s: %v\n", dir, err)
		}
	}
	//cleanup
	close(jobs)    //no more incoming jobs
	wg.Wait()      //wait until workers are done hashing
	close(results) //tell matcher no more incoming results
	<-matcherDone  //wait until matcher is done writing
	fmt.Printf("\n[*] Scan Complete! Found %d matches in %v\n", matchCount, time.Since(startTime))
	fmt.Println("\nPress Enter to exit...")
	bufio.NewReader(os.Stdin).ReadBytes('\n')
}

// worker reads file paths, calculates MD5, and sends to results channel
func worker(jobs <-chan string, results chan<- Result, wg *sync.WaitGroup) {
	defer wg.Done()
	for path := range jobs {
		file, err := os.Open(path)
		if err != nil {
			results <- Result{Path: path, Err: err}
			continue
		}
		hash := md5.New()
		if _, err := io.Copy(hash, file); err != nil {
			file.Close()
			results <- Result{Path: path, Err: err}
			continue
		}
		file.Close()
		//should be lower case by default
		hashString := hex.EncodeToString(hash.Sum(nil))
		results <- Result{Path: path, Hash: hashString, Err: nil}
	}
}

// reads hashfile andreturns map for O(1) lookups
func loadKnownHashes(filepath string) map[string]bool {
	hashes := make(map[string]bool)
	file, err := os.Open(filepath)
	if err != nil {
		return hashes
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		//force lowercase hashing
		hash := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if hash != "" {
			hashes[hash] = true
		}
	}
	return hashes
}

// detect OS and return all root drives/paths to scan
func getRootDirectories() []string {
	var roots []string
	if runtime.GOOS == "windows" {
		//find all mounted drives on windows from A-Z
		for driveLetter := 'A'; driveLetter <= 'Z'; driveLetter++ {
			drivePath := string(driveLetter) + ":\\"
			if _, err := os.Stat(drivePath); err == nil {
				roots = append(roots, drivePath)
			}
		}
	} else {
		// macOS/Linux
		roots = append(roots, "/")
	}
	return roots
}
