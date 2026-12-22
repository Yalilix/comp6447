#include <stdlib.h>

struct Node {
    char data;      // offset 0
    struct Node* next;  // offset 8
};

int main() {
	return 1;
}

struct Node *new(struct Node *head, int counter) {
	while (counter <= 9) {
		struct Node *new_node = malloc(16);
		
		if (new_node == NULL) {
			exit(1);
		}

		if (head == NULL) {
			head = new_node;
		} else {
			new_node->next = head;
			head = new_node;
		}
		new_node->data = counter + 0x41;
		counter++;
	} 
	return head;
}